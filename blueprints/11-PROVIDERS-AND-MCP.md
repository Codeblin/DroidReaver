# LLM providers, context management and MCP

## Model independence

Use a provider abstraction supporting a common request/response contract and capability discovery. Initial implementation may target one OpenAI-compatible endpoint (for example Z.ai general API), but do not hardcode a vendor into the assessment model. Future candidates include OpenRouter, OpenAI, Anthropic and local inference via Ollama or compatible servers. Verify actual API support, pricing, tool schemas and terms at implementation time. A chat subscription is not necessarily usable through a general API.

Capture provider/model identity, structured-call capabilities, context/output limits, usage metadata, error classes and cancellation behavior. Handle unsupported capabilities explicitly rather than quietly falling back to unreliable behavior. Keep API keys in appropriate secret storage; never place them in prompts or logs. Support a mock provider for deterministic tests.

## Context economy

Load skills on demand. Index artifacts and retrieve selected relevant sections rather than repeatedly sending large decompiled outputs. Use bounded structured summaries with provenance, task-local context and persistent state. Context compaction must retain unresolved questions and evidence references. Do not equate compression with verification. Track usage and cost of summarization as well as worker requests.

Model selection can be configurable per session; later, model routing may be evaluated for efficiency. Start with one model and measure before introducing a complex routing system. No autonomous provider changes that circumvent budgets or data handling policy.

## MCP interface

MCP is a future interoperability layer, not a prerequisite for the native agent runtime. It can allow external clients such as compatible coding assistants to access selected DroidReaver capabilities. Reuse the same typed tool contracts, workspace service, policy and audit mechanisms. Default to read-only exposure; explicit permissions are required for other operations. Do not expose credentials, arbitrary shell access, policy mutation or uncontrolled execution through MCP. Keep built-in agent orchestration independent of MCP client availability.
