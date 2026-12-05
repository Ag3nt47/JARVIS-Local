# Inference routing and llama.cpp chat

## Integration status

This change supplies whole-model chat routing and a loopback llama.cpp
chat adapter. Application configuration and service wiring remain unfinished.

The router selects a configured chat target. Explicit fallback occurs only
on typed transport failures before a stream fragment is delivered.
Invalid responses and application errors propagate. Completion, cancellation
and caller closure release the upstream stream.

The llama.cpp adapter supports chat and streaming and preserves tool-call
identity through ChatService, including repeated calls to the same function.
The existing Ollama embedding path is unchanged.

Implementation:
- `src/jarvis/os_shell/inference_router.py`
- `src/jarvis/providers/llama_cpp.py`
- `src/jarvis/chat.py`

## Verified Windows baseline

Code revision: `95c433709cc470460508d1ba351d7a73aefbda4d`.

At this revision, repository Ruff checks passed and the full local suite
reported **315 passed, 1 skipped**. GitHub Python 3.11, Python 3.12,
dependency-audit and secret-scan checks passed. CodeQL and scorecard were
reported as skipped.

The live trial on 2026-12-05 used:
- `F:/llama.cpp/b12681/llama-server.exe`
- Ollama's existing `llama3:latest` GGUF model
- NVIDIA GeForce GTX 1060, Vulkan0
- 12 GPU layers, with the remaining allocation on Windows CPU
- Context 2048, batch and microbatch 128, one parallel slot
- HTTP listener `127.0.0.1:9931`
- Verbose logging to capture layer assignments and allocation

The server log confirmed `offloaded 12/33 layers`, with a 1698.34 MiB
Vulkan0 model buffer and a 2739.47 MiB CPU-mapped model buffer.

Observed results:
- Startup: 40.951 seconds.
- Chat: completed with `4` for 2+2 in 3.595 seconds.
- Streaming: completed exactly once with `7` for 3+4 in 1.915 seconds.
- The trial server was stopped afterward.

These elapsed times cover two short requests and provide a functional smoke
test. Controlled throughput comparisons remain separate work.

Local evidence directory:
`%LOCALAPPDATA%/JARVIS/inference-trials/20261205T214742-679480Z-windows-verbose/`

It contains `summary.json` and `server.log`. Verbose logging was needed to
capture the layer-allocation evidence in this trial.

## Remaining verification

Consilium task 52 remains in progress. It still requires:
- Application configuration and service integration, coordinated with task 47.
- A live authenticated peer adapter and whole-model routing verification.
- End-to-end chat through a llama.cpp backend using both enrolled computers,
  with remote layer allocation and RPC execution evidence from both sides.
- Failure, cancellation and cleanup checks for the integrated deployment.
- Controlled comparisons before choosing a distributed execution policy.

The Windows baseline verifies local CPU/GPU execution. Cross-computer model
execution through this adapter remains unverified.
