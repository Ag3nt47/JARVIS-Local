"""Chat adapter for an owner-managed loopback llama.cpp server.

The server owns model loading and any RPC layer split. This client does not
start services or claim that a configured split has been verified.
"""

from __future__ import annotations

import ipaddress
import json
import sys
from collections.abc import AsyncGenerator, Sequence
from typing import Any

import httpx

from .generation_options import GenerationOptions
from .ollama import OllamaError, OllamaUnavailable

_MAX_EVENT_CHARS = 1_048_576


def _object(raw: str | bytes) -> dict[str, Any]:
    try:
        value = json.loads(raw)
    except (ValueError, UnicodeDecodeError) as exc:
        raise OllamaError("llama.cpp returned invalid JSON") from exc
    if not isinstance(value, dict):
        raise OllamaError("llama.cpp returned a non-object response")
    if value.get("error") is not None:
        raise OllamaError("llama.cpp reported an inference error")
    return value


def _http_error(exc: httpx.HTTPError) -> OllamaError:
    if isinstance(exc, (httpx.TimeoutException, httpx.NetworkError, httpx.RemoteProtocolError)):
        return OllamaUnavailable("llama.cpp connection failed or timed out")
    if isinstance(exc, httpx.HTTPStatusError):
        return OllamaError(f"llama.cpp request failed (HTTP {exc.response.status_code})")
    return OllamaError("llama.cpp request failed")


async def _close_response(response: httpx.Response, active_error: BaseException | None) -> None:
    try:
        await response.aclose()
    except Exception as exc:
        if active_error is not None:
            active_error.add_note(f"llama.cpp response cleanup also raised {type(exc).__name__}")
        elif isinstance(exc, httpx.HTTPError):
            raise _http_error(exc) from exc
        else:
            raise


def _tool_calls(raw: Any, *, wire: bool, prefix: str = "") -> list[dict[str, Any]]:
    if raw is None:
        return []
    if not isinstance(raw, list):
        raise OllamaError("llama.cpp tool calls must be a list")

    result = []
    seen = set()
    for index, call in enumerate(raw):
        if not isinstance(call, dict):
            raise OllamaError("llama.cpp returned an invalid tool call")
        identifier = call.get("id")
        if wire and "id" not in call:
            # Native Ollama history can omit call IDs.
            identifier = f"jarvis-{prefix}-{index}"
        function = call.get("function")
        if (
            not isinstance(identifier, str)
            or not identifier.strip()
            or identifier in seen
            or call.get("type", "function") != "function"
            or not isinstance(function, dict)
            or not isinstance(function.get("name"), str)
            or not function["name"].strip()
        ):
            raise OllamaError("llama.cpp returned invalid tool-call metadata")
        seen.add(identifier)

        arguments = function.get("arguments")
        if isinstance(arguments, str):
            try:
                arguments = json.loads(arguments)
            except ValueError as exc:
                raise OllamaError("Tool arguments contain invalid JSON") from exc
        elif not wire:
            raise OllamaError("llama.cpp tool arguments must be JSON strings")
        if not isinstance(arguments, dict):
            raise OllamaError("Tool arguments must describe a JSON object")
        try:
            encoded = json.dumps(
                arguments, ensure_ascii=False, allow_nan=False, separators=(",", ":")
            )
        except (TypeError, ValueError) as exc:
            raise OllamaError("Tool arguments are not valid JSON") from exc

        result.append(
            {
                "id": identifier,
                "type": "function",
                "function": {
                    "name": function["name"],
                    "arguments": encoded if wire else arguments,
                },
            }
        )
    return result


def _wire_messages(messages: Sequence[dict[str, Any]]) -> list[dict[str, Any]]:
    result = []
    pending: dict[str, str] = {}
    for index, original in enumerate(messages):
        if not isinstance(original, dict):
            raise OllamaError("Chat messages must be objects")
        role = original.get("role")
        if role not in ("system", "user", "assistant", "tool"):
            raise OllamaError("Chat message has an unsupported role")
        if pending and role != "tool":
            raise OllamaError("Tool calls are missing their results")

        calls = (
            _tool_calls(original.get("tool_calls"), wire=True, prefix=str(index))
            if role == "assistant"
            else []
        )
        content = original.get("content")
        if content is None and role == "assistant" and calls:
            content = ""
        if not isinstance(content, str):
            raise OllamaError("This llama.cpp adapter requires text chat messages")
        message: dict[str, Any] = {"role": role, "content": content}

        if calls:
            message["tool_calls"] = calls
            pending = {call["id"]: call["function"]["name"] for call in calls}
        if role == "tool":
            name = original.get("tool_name", original.get("name"))
            if name is not None and not isinstance(name, str):
                raise OllamaError("Tool result name must be text")
            identifier = original.get("tool_call_id")
            if identifier is None:
                matches = [
                    item
                    for item, function_name in pending.items()
                    if name is None or name == function_name
                ]
                if len(matches) != 1:
                    raise OllamaError("Tool result has an ambiguous or unknown call ID")
                identifier = matches[0]
            if (
                not isinstance(identifier, str)
                or identifier not in pending
                or (name is not None and pending[identifier] != name)
            ):
                raise OllamaError("Tool result does not match a pending call")
            message["tool_call_id"] = identifier
            pending.pop(identifier)
        result.append(message)

    if pending:
        raise OllamaError("Tool calls are missing their results")
    return result


def _choice(payload: dict[str, Any]) -> dict[str, Any]:
    choices = payload.get("choices")
    if not isinstance(choices, list) or len(choices) != 1:
        raise OllamaError("llama.cpp must return exactly one chat choice")
    choice = choices[0]
    if (
        not isinstance(choice, dict)
        or type(choice.get("index", 0)) is not int
        or choice.get("index", 0) != 0
    ):
        raise OllamaError("llama.cpp returned an invalid chat choice")
    return choice


def _model(payload: dict[str, Any], selected: str) -> str:
    model = payload.get("model", selected)
    if not isinstance(model, str) or not model.strip():
        raise OllamaError("llama.cpp returned an invalid model identifier")
    return model


async def _events(response: httpx.Response) -> AsyncGenerator[str, None]:
    parts: list[str] = []
    size = 0
    first = True
    async for line in response.aiter_lines():
        if first:
            line = line.removeprefix("\ufeff")
            first = False
        if len(line) > _MAX_EVENT_CHARS:
            raise OllamaError("llama.cpp stream event is too large")
        if not line:
            if parts:
                yield "\n".join(parts)
                parts.clear()
            size = 0
            continue
        if line.startswith(":"):
            continue
        field, separator, value = line.partition(":")
        if separator and value.startswith(" "):
            value = value[1:]
        if field == "data":
            size += len(value) + 1
            if size > _MAX_EVENT_CHARS:
                raise OllamaError("llama.cpp stream event is too large")
            parts.append(value)
    if parts:
        raise OllamaError("llama.cpp stream ended inside an event")


class LlamaCppProvider:
    """Borrow a local server through its chat-completions endpoint."""

    def __init__(
        self,
        base_url: str,
        chat_model: str,
        *,
        timeout_seconds: float = 300,
        temperature: float = 0.2,
        max_tokens: int = 512,
        auth_token: str | None = None,
    ) -> None:
        url = httpx.URL(base_url)
        host = url.host
        try:
            loopback = ipaddress.ip_address(host).is_loopback
        except ValueError:
            loopback = host == "localhost"
        if (
            url.scheme not in ("http", "https")
            or not loopback
            or url.username
            or url.password
            or url.query
            or url.fragment
            or url.path not in ("", "/")
        ):
            raise ValueError("llama.cpp requires a loopback server root URL")
        if not isinstance(chat_model, str):
            raise TypeError("Chat model must be a string")
        if not chat_model.strip():
            raise ValueError("A chat model is required")
        if type(max_tokens) is not int:
            raise TypeError("Maximum output tokens must be an integer")
        if max_tokens <= 0:
            raise ValueError("Maximum output tokens must be positive")

        self.base_url = str(url).rstrip("/")
        self.chat_model = chat_model
        self.temperature = temperature
        self.max_tokens = max_tokens
        headers = {"Authorization": f"Bearer {auth_token}"} if auth_token is not None else {}
        self._client = httpx.AsyncClient(
            base_url=self.base_url,
            timeout=timeout_seconds,
            headers=headers,
            trust_env=False,
            follow_redirects=False,
        )

    async def health(self) -> bool:
        """Probe readiness without reading a body or following redirects."""
        try:
            async with self._client.stream(
                "GET", "/health", timeout=5.0, follow_redirects=False
            ) as response:
                return response.status_code == 200
        except httpx.HTTPError:
            return False

    async def close(self) -> None:
        await self._client.aclose()

    def _body(
        self,
        messages: Sequence[dict[str, Any]],
        model: str | None,
        *,
        streaming: bool,
        tools: Sequence[dict[str, Any]] | None = None,
        options: GenerationOptions | None = None,
    ) -> dict[str, Any]:
        selected = self.chat_model if model is None else model
        if not isinstance(selected, str) or not selected.strip():
            raise OllamaError("A nonempty model identifier is required")
        body: dict[str, Any] = {
            "model": selected,
            "messages": _wire_messages(messages),
            "stream": streaming,
            "n": 1,
            "temperature": self.temperature
            if options is None or options.temperature is None
            else options.temperature,
            "max_tokens": self.max_tokens
            if options is None or options.max_tokens is None
            else options.max_tokens,
        }
        if tools:
            body["tools"] = list(tools)
        return body

    async def chat(
        self,
        messages: Sequence[dict[str, Any]],
        *,
        model: str | None = None,
        tools: Sequence[dict[str, Any]] | None = None,
        options: GenerationOptions | None = None,
    ) -> dict[str, Any]:
        body = self._body(messages, model, streaming=False, tools=tools, options=options)
        response = None
        try:
            request = self._client.build_request("POST", "/v1/chat/completions", json=body)
            response = await self._client.send(request, stream=True)
            response.raise_for_status()
            payload = _object(await response.aread())
            choice = _choice(payload)
            message = choice.get("message")
            if not isinstance(message, dict) or message.get("role", "assistant") != "assistant":
                raise OllamaError("llama.cpp returned an invalid assistant message")
            calls = _tool_calls(message.get("tool_calls"), wire=False)
            content = message.get("content")
            if content is None and calls:
                content = ""
            reason = choice.get("finish_reason")
            if (
                not isinstance(content, str)
                or reason not in ("stop", "length", "tool_calls")
                or (reason == "tool_calls") != bool(calls)
            ):
                raise OllamaError("llama.cpp returned an invalid chat completion")
            normalized: dict[str, Any] = {"role": "assistant", "content": content}
            if calls:
                normalized["tool_calls"] = calls
            result = {
                "message": normalized,
                "model": _model(payload, body["model"]),
                "done": True,
                "done_reason": reason,
                "backend": "llama_cpp",
            }
            if isinstance(payload.get("usage"), dict):
                result["usage"] = dict(payload["usage"])
            return result
        except httpx.HTTPError as exc:
            raise _http_error(exc) from exc
        finally:
            if response is not None:
                await _close_response(response, sys.exception())

    async def stream_chat(
        self,
        messages: Sequence[dict[str, Any]],
        *,
        model: str | None = None,
    ) -> AsyncGenerator[dict[str, Any], None]:
        body = self._body(messages, model, streaming=True)
        response = None
        terminal: dict[str, Any] | None = None
        completed = False
        try:
            request = self._client.build_request("POST", "/v1/chat/completions", json=body)
            response = await self._client.send(request, stream=True)
            response.raise_for_status()
            content_type = response.headers.get("content-type", "").split(";", 1)[0]
            if content_type.strip().lower() != "text/event-stream":
                raise OllamaError("llama.cpp did not return an event stream")

            async for event in _events(response):
                if event.strip() == "[DONE]":
                    if terminal is None:
                        raise OllamaError("llama.cpp stream has no completion choice")
                    completed = True
                    break

                payload = _object(event)
                if payload.get("choices") == []:
                    if terminal is None or not isinstance(payload.get("usage"), dict):
                        raise OllamaError("llama.cpp returned an invalid usage event")
                    terminal["usage"] = dict(payload["usage"])
                    continue
                if terminal is not None:
                    raise OllamaError("llama.cpp sent choices after completion")

                choice = _choice(payload)
                delta = choice.get("delta")
                if not isinstance(delta, dict) or delta.get("role", "assistant") != "assistant":
                    raise OllamaError("llama.cpp returned an invalid stream delta")
                if delta.get("tool_calls") or delta.get("function_call"):
                    raise OllamaError("Streamed tool calls require the chat method")
                content = delta.get("content")
                if content is None:
                    content = ""
                if not isinstance(content, str):
                    raise OllamaError("llama.cpp returned invalid stream content")
                reason = choice.get("finish_reason")
                fragment = {
                    "content": content,
                    "done": False,
                    "model": _model(payload, body["model"]),
                    "backend": "llama_cpp",
                }
                if reason is not None:
                    if reason not in ("stop", "length"):
                        raise OllamaError("llama.cpp returned an unsupported finish reason")
                    terminal = {**fragment, "done": True, "done_reason": reason}
                elif content:
                    yield fragment

            if not completed:
                raise OllamaError("llama.cpp stream ended before its completion marker")
        except httpx.HTTPError as exc:
            raise _http_error(exc) from exc
        finally:
            if response is not None:
                await _close_response(response, sys.exception())

        # Release the HTTP response before exposing successful completion.
        assert terminal is not None
        yield terminal
