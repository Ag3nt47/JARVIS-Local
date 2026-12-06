# Inference routing and llama.cpp chat

## Integration status

JARVIS supplies whole-model chat routing, a loopback llama.cpp chat adapter and
a signed federation chat client. Application configuration and service wiring
select Ollama or llama.cpp for chat, keep embeddings and model discovery on
Ollama, report the selected backend independently in health responses, and
close the owned llama.cpp client during application shutdown.

The router selects a configured chat target. Explicit fallback occurs only
on typed transport failures before a stream fragment is delivered.
Invalid responses and application errors propagate. Completion, cancellation
and caller closure release the upstream stream.

The llama.cpp adapter supports chat and streaming and preserves tool-call
identity through ChatService, including repeated calls to the same function.
The existing Ollama embedding path is unchanged. A llama.cpp server owns model
loading and any RPC layer allocation; JARVIS deliberately connects through its
loopback HTTP interface instead of duplicating llama.cpp process or split-layer
management.

Implementation:
- `src/jarvis/os_shell/inference_router.py`
- `src/jarvis/providers/llama_cpp.py`
- `src/jarvis/providers/federated.py`
- `src/jarvis/chat.py`

## Signed peer client

The federation client sends signed `compute.chat` requests to an explicitly
configured peer origin. The owner supplies the signing key, certificate trust
and a live authorization callback binding that peer to the origin. Authorization
is checked during each request and before returning a reply.

HTTPS verifies the server certificate and hostname. Literal loopback HTTP
requires explicit opt-in. Redirects and environment proxies are disabled.
Serialized envelope headers are limited to 8,192 UTF-8 bytes and decoded
response bodies to 1 MiB.

Only connection-establishment failures permit configured fallback.
Authentication failures, revocation, HTTP rejections, malformed replies and
ambiguous dispatched requests propagate as errors. Returned request identity
and model must match exactly; model aliases require future explicit support.

The capability supports text messages without tools. Its streaming interface
returns one buffered terminal fragment carrying the reply and `buffered: true`.
Signed `max_tokens` and `temperature` limits reach the selected local backend
without mutating shared provider defaults. Returned text retains a defensive
size ceiling.

Tests cover signatures through the real FastAPI endpoint in process, buffered
content through the router, scope denial, revocation, response limits,
cancellation and fallback boundaries. Deployed enrollment and cross-computer
operation remain separate from the provider's protocol tests; they do not
weaken the default local-only route.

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

## Cross-computer split acceptance

The physical Windows–Mac trial used llama.cpp b12681 at upstream commit
`d141011c25781519123be51019441cd710260cb2`, a Llama 3 8B Q4_0 model, four CPU
threads, flash attention disabled, and a 1 Gbps Ethernet link. Windows reached
the Mac Metal RPC worker through an authenticated loopback tunnel. Logs on both
computers confirmed the requested remote layer assignments and normal RPC
shutdown; the Mac worker remained below memory pressure and did not add swap.

The controlled placement sweep kept Windows CPU layers first and GTX 1060
layers 21–32, including output, fixed while moving consecutive intermediate
layers to the Mac:

| Placement | Prompt 128 tok/s | Generation 32 tok/s |
| --- | ---: | ---: |
| Windows only | 101.040187 | 5.737860 |
| 1 Mac layer | 50.838052 | 5.242639 |
| 3 Mac layers | 32.659708 | 4.877250 |
| 6 Mac layers | 17.056548 | 4.613644 |

Every physical split was slower than Windows-only inference and performance
worsened monotonically as more layers crossed the host boundary. A separate
buffer-matched Windows-local control used the same GTX allocation directly and
through llama.cpp RPC: prompt throughput fell from 102.213469 to 10.026 tok/s
and generation from 5.836124 to 4.755 tok/s. That control excluded Ethernet,
TLS, and the Mac, showing that those components are not required for the
dominant measured penalty.

For this hardware and llama.cpp build, production policy is whole-model host
placement. Cross-host layer splitting is accepted as a diagnostic capability,
not an automatic route. Reconsider it only after an upstream RPC change, a
different transport/backend, or a new buffer-matched benchmark demonstrates a
benefit. JARVIS therefore keeps split ownership behind the loopback llama.cpp
server boundary while its inference router selects complete local or enrolled
peer models.

The benchmark runner, machine-readable plans, validation rules, and retained
artifact locations are documented in the Consilium repository's
`docs/LLAMA_SPLIT_BENCHMARK_2026-12-05.md` and
`docs/LLAMA_RPC_TRANSPORT_AUDIT_2026-12-05.md` reports.
