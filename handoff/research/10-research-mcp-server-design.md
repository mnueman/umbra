# Subagent: Research MCP server design

Source: agent-abc1b724f8328a347.jsonl

## Task given to the subagent (verbatim)

Research task (web research; write NO code and change NO files). Output a structured markdown report, under about 2000 words, with a source URL for every claim.

Context: I'm designing how a deterministic anomaly-detection platform (a Python library with typed, versioned outputs: findings, cases, proposed response actions behind human approval gates) is exposed to other teams' AI agents through a Model Context Protocol (MCP) server, so teams can bring their own LLM. The platform must stay deterministic: an LLM may call it and read results, but never sets scores or thresholds and never executes response actions without a human approval.

I need, from the CURRENT MCP specification (modelcontextprotocol.io; give the spec version/date you read):
1. The server primitives (tools, resources, prompts) and when each is appropriate; how tool input/output schemas work (including structured tool output / outputSchema if present in the current spec); pagination; progress notifications and long-running operations; cancellation.
2. Transports (stdio, Streamable HTTP) and the authorization model for remote servers (OAuth 2.1 profile, protected resource metadata, token audience binding); what the spec says about tool annotations such as readOnlyHint / destructiveHint and their trust caveats.
3. Security best practices from the spec and from reputable sources (for example the MCP security best practices page, OWASP guidance on LLM / agent tool use): confused-deputy, token passthrough, prompt injection through tool results, least privilege, human-in-the-loop for destructive actions, input validation, rate limiting, audit logging.
4. The official Python SDK (package name, the FastMCP-style high-level API, how to declare tools with typed inputs and outputs, how to run over stdio and over HTTP), with a minimal example of declaring a tool from the docs. Quote the doc example, do not invent API names.
5. Versioning and compatibility guidance for tools (changing a tool's schema without breaking clients).

Be precise; distinguish what the spec states from your own inference. If something is unclear or changed between spec versions, say so.

## Final report (verbatim)

# MCP research report: exposing a deterministic anomaly-detection platform to other teams' agents

**Spec version read:** MCP **2026-07-28**. It is the current revision: `/specification/latest` resolves to it, and it is built on `schema/2026-07-28/schema.ts` (https://modelcontextprotocol.io/specification/latest). A Microsoft guide reports that no newer revision or release candidate existed as of 2026-11-26 (https://microsoft.github.io/mcp-azure-security-guide/whats-new/). I did not verify that claim myself.

**This revision differs sharply from 2025-11-25, so material written for older versions is often wrong:**
- **No sessions and no `initialize` handshake.** Every request carries its protocol version and capabilities in `_meta`. Servers MUST implement `server/discover`.
- **`Mcp-Session-Id` is removed**, along with the HTTP GET stream and SSE resumability.
- **Tasks moved out of the core** into an extension.
- **Server-initiated requests are replaced** by "Multi Round-Trip Requests" (`InputRequiredResult`).
- **Roots, Sampling and Logging are deprecated.**

Source: https://modelcontextprotocol.io/specification/2026-07-28/changelog.md

---

## 1. Server primitives, schemas, pagination, progress, cancellation

### Primitives and who controls them
The spec's control table (https://modelcontextprotocol.io/specification/2026-07-28/server.md):

| Primitive | Control | Description | Example |
|---|---|---|---|
| Prompts | User-controlled | "Interactive templates invoked by user choice" | Slash commands |
| Resources | Application-controlled | "Contextual data attached and managed by the client" | File contents |
| Tools | Model-controlled | "Functions exposed to the LLM to take actions" | API POST requests |

**Inference:**
- **Tools** fit query and read operations the agent decides to call (`get_findings`, `get_case`) and the *propose-only* action requests.
- **Resources** fit stable, addressable read-only artifacts such as a case by URI, a detector catalog or a schema document.
- **Prompts** fit vetted triage workflows that the user picks.

### Tool definitions
Fields are `name`, `title`, `description`, `icons`, `inputSchema` (required) and the optional `outputSchema`, `annotations` and `_meta` (https://modelcontextprotocol.io/specification/2026-07-28/server/tools.md).

- **`inputSchema`:**
  - It "**MUST** be a valid JSON Schema object (not `null`)" with `type: "object"` at the root, and defaults to JSON Schema 2020-12.
  - For tools with no parameters, `{ "type": "object", "additionalProperties": false }` is "**Recommended**".
  - 2026-07-28 loosened both schemas to allow any 2020-12 keyword, including `oneOf`, `$ref` and `if`/`then` (SEP-2106) (https://modelcontextprotocol.io/specification/2026-07-28/changelog.md).
  - The schema reference warns that type constraints inside `oneOf` branches "are not enforced for whichever branch does not match". It advises declaring `properties` at the root and keeping branches to `required` (https://modelcontextprotocol.io/specification/2026-07-28/schema.md).
- **Structured output** (https://modelcontextprotocol.io/specification/2026-07-28/server/tools.md):
  - `structuredContent` "can be any JSON value … that conforms to the tool's `outputSchema` if one is defined."
  - "If an output schema is provided: Servers **MUST** provide structured results that conform to this schema. Clients **SHOULD** validate structured results against this schema."
  - "For backwards compatibility, a tool that returns structured content SHOULD also return the serialized JSON in a TextContent block."
- **Two kinds of error:**
  - *Protocol errors* (unknown tool, malformed request) are JSON-RPC errors.
  - *Tool execution errors* (input validation, business logic) are returned with `isError: true` "that language models can use to self-correct."
- **Listing tools:**
  - `tools/list` "**MUST NOT** vary per-connection … **MAY** vary by the authorization presented on the request." This lets you hide action-proposal tools from tokens without that scope.
  - Servers "**SHOULD** return tools in a deterministic order."
- **Stateful tools (non-normative):** with no sessions, cross-call state uses explicit handles passed as arguments, such as a case ID. "For authenticated servers, a handle is a name, not a capability. The server should validate the caller's authorization against the handle on every call."

### Pagination
Source: https://modelcontextprotocol.io/specification/2026-07-28/server/utilities/pagination.md
- Cursors are opaque, and page size is set by the server.
- Only `tools/list`, `resources/list`, `resources/templates/list` and `prompts/list` paginate.
- "Invalid cursors **SHOULD** result in an error with code -32602."
- **Inference:** paginating `tools/call` results, such as large finding sets, is not covered by the protocol. You would design your own cursor argument and return field in the tool schema.

### Progress
Source: https://modelcontextprotocol.io/specification/2026-07-28/basic/utilities/progress.md
- The client puts `progressToken` in `_meta`, and the server "**MAY**" send `notifications/progress` with `progress`, `total` and `message`.
- "The `progress` value **MUST** increase with each notification."
- On Streamable HTTP these notifications flow only on that request's SSE response stream (https://modelcontextprotocol.io/specification/2026-07-28/basic/transports/streamable-http.md).

### Cancellation
Source: https://modelcontextprotocol.io/specification/2026-07-28/basic/utilities/cancellation.md
- **On Streamable HTTP**, "Closing the SSE response stream is the cancellation signal. The server **MUST** treat a client disconnect as cancellation."
- **On stdio**, the client "**MUST** send a `notifications/cancelled`."
- Servers "**MAY** ignore cancellation notifications if … the request cannot be cancelled."
- Implementations "**SHOULD** establish timeouts … **SHOULD** always enforce a maximum timeout."

### Long-running operations
This is now the **Tasks extension** (`io.modelcontextprotocol/tasks`), not core (https://modelcontextprotocol.io/extensions/tasks/overview.md).
- The server may return `resultType: "task"` with a `taskId`, `ttlMs` and `pollIntervalMs`.
- Clients poll `tasks/get` and supply input with `tasks/update`.
- Statuses are `working`, `input_required`, `completed`, `failed` and `cancelled`. "Cancellation is cooperative."
- The server must "Never return a task to a client that did not declare support."
- The overview lists "Human-in-the-loop workflows. Approval gates" as a use case.
- Its maturity is unclear. The Microsoft guide calls Tasks "beta" (https://microsoft.github.io/mcp-azure-security-guide/whats-new/), and host support "varies by client".

---

## 2. Transports, authorization, annotations

### Transports
Source: https://modelcontextprotocol.io/specification/2026-07-28/basic/transports.md

**stdio** (https://modelcontextprotocol.io/specification/2026-07-28/basic/transports/stdio.md):
- Messages are newline-delimited JSON-RPC.
- "The server **MUST NOT** write anything to its `stdout` that is not a valid MCP message."
- `stderr` is allowed for logs.

**Streamable HTTP** (https://modelcontextprotocol.io/specification/2026-07-28/basic/transports/streamable-http.md):
- One endpoint, every message sent as a POST. The response is JSON or an SSE stream scoped to that request.
- Security rules:
  - Servers "**MUST** validate the `Origin` header … to prevent DNS rebinding."
  - Local servers "**SHOULD** bind only to localhost."
  - Servers "**SHOULD** implement proper authentication for all connections."
- Headers:
  - `MCP-Protocol-Version`, `Mcp-Method` and `Mcp-Name` are required.
  - Servers "**MUST** reject requests where the values specified in the headers do not match" the body, with HTTP 400 and `HeaderMismatch -32020`.
  - Tool parameters can be mirrored into `Mcp-Param-*` headers with `x-mcp-header`. Servers "**SHOULD NOT** mark sensitive parameters" this way.

### Authorization (HTTP only)
Source: https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization.md

- **Scope of the spec:**
  - Authorization is "**OPTIONAL**".
  - HTTP implementations "**SHOULD** conform".
  - "STDIO transport **SHOULD NOT** follow this specification, and instead retrieve credentials from the environment."
- **Basis:** OAuth 2.1 draft-13. The MCP server is an OAuth 2.1 resource server.
- **Discovery:**
  - "MCP servers **MUST** implement OAuth 2.0 Protected Resource Metadata (RFC9728)."
  - A 401 carries `WWW-Authenticate: Bearer resource_metadata=…, scope=…`.
- **Audience binding:**
  - Clients "**MUST** implement Resource Indicators (RFC 8707)", sending `resource` = the canonical server URI in both authorization and token requests.
  - Servers "**MUST** validate that access tokens were issued specifically for them as the intended audience", "**MUST** only accept tokens that are valid for use with their own resources", and "**MUST NOT** accept or transit any other tokens."
- **Least privilege and step-up:**
  - Insufficient scope gets a 403 with `error="insufficient_scope"`.
  - "Servers **MUST** account for scope hierarchies."
- **Other client requirements:**
  - PKCE with S256 is mandatory (https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization/security-considerations.md).
  - RFC 9207 `iss` validation is new in this revision.
  - Dynamic Client Registration is now deprecated in favor of Client ID Metadata Documents.

### Tool annotations
Source: https://modelcontextprotocol.io/specification/2026-07-28/schema.md

The `ToolAnnotations` fields and defaults:
- `readOnlyHint` (default false)
- `destructiveHint` (default true; "meaningful only when `readOnlyHint == false`")
- `idempotentHint` (default false)
- `openWorldHint` (default true)

The trust caveats, verbatim:
- "all properties in `ToolAnnotations` are **hints**. They are not guaranteed to provide a faithful description of tool behavior … Clients should never make tool use decisions based on `ToolAnnotations` received from untrusted servers."
- From the tools page: "clients **MUST** consider tool annotations to be untrusted unless they come from trusted servers" (https://modelcontextprotocol.io/specification/2026-07-28/server/tools.md).
- From the spec index: "descriptions of tool behavior such as annotations should be considered untrusted, unless obtained from a trusted server" (https://modelcontextprotocol.io/specification/latest).

**Inference:** set the annotations accurately, for example `readOnlyHint: true` on queries and `destructiveHint: false` on propose-only tools, as UX hints for the host. Never rely on them for safety. The approval gate must live server-side in your platform.

---

## 3. Security best practices

### What the spec itself requires
**On tools** (https://modelcontextprotocol.io/specification/2026-07-28/server/tools.md):
- "Servers **MUST**: Validate all tool inputs; Implement proper access controls; Rate limit tool invocations; Sanitize tool outputs."
- "Clients **SHOULD**: Prompt for user confirmation on sensitive operations … Validate tool results before passing to LLM … Implement timeouts … Log tool usage for audit purposes."
- On human-in-the-loop: "there **SHOULD** always be a human in the loop with the ability to deny tool invocations."

**From the MCP Security Best Practices page** (https://modelcontextprotocol.io/docs/2026-07-28/tutorials/security/security_best_practices.md):
- **Token passthrough:** "MCP servers **MUST NOT** accept any tokens that were not explicitly issued for the MCP server." The listed risks include broken audit trails, because the server "will be unable to identify or distinguish between MCP Clients."
- **Confused deputy:** this applies to proxy servers that use a static client ID toward a third-party AS. They "**MUST** implement per-client consent", with exact `redirect_uri` matching and single-use `state` values.
- **State handle hijacking** (new, replaces "session hijacking"): servers "**MUST NOT** treat possession of a state handle as authentication." They "**SHOULD** bind handles server-side to the authenticated user, for example by keying stored state as `<user_id>:<handle>` where the user ID is derived from the verified token."
- **Scope minimization:** start with a minimal scope and elevate incrementally. The listed common mistakes include "Using wildcard or omnibus scopes" and "Treating claimed scopes in token as sufficient without server-side authorization logic."
- **Other topics on the page:** SSRF during OAuth discovery, local server compromise, and authorization URL scheme validation.

**Upstream:** the spec delegates cancelling an upstream action to the separate upstream token. "The MCP server **MUST NOT** pass through the token it received from the MCP client" (https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization/security-considerations.md).

### OWASP guidance
**OWASP LLM06:2025 Excessive Agency** (https://genai.owasp.org/llmrisk/llm062025-excessive-agency/):
- Minimize extensions, their functionality and their permissions.
- "Utilise human-in-the-loop control to require a human to approve high-impact actions."
- "Complete mediation: Implement authorization in downstream systems rather than relying on an LLM to decide if an action is allowed."
- Logging and rate limiting are listed as damage-limiting, not preventive.

**OWASP LLM01 Prompt Injection** (https://genai.owasp.org/llmrisk/llm01-prompt-injection/):
- "Indirect prompt injections occur when an LLM accepts input from external sources."
- Mitigations: deterministic output-format validation, least privilege, human approval for privileged operations, and "Segregate and identify external content."
- **Relevance (inference):** this matters because your findings embed attacker-influenced strings such as log lines, hostnames and user agents.

**OWASP AI Agent Security Cheat Sheet** (https://cheatsheetseries.owasp.org/cheatsheets/AI_Agent_Security_Cheat_Sheet.html):
- "Fail closed for unknown tools or missing approval requirements."
- Approvals should be bound to the specific action and consumed once. Changed parameters require new approval.
- "Log all agent decisions, tool calls, and outcomes."

**OWASP MCP Security Cheat Sheet** (https://cheatsheetseries.owasp.org/cheatsheets/MCP_Security_Cheat_Sheet.html):
- Treat "every tool response as untrusted data, including responses from approved servers."
- "Pin reviewed tool definitions using cryptographic hashes", including annotations, to defend against "rug pulls."
- Use strict schemas (`additionalProperties: false`, `pattern`).
- Enforce read-only access at the data source, not by filtering queries.
- Apply rate limits, quotas and timeouts per tenant.
- Log invocations with parameters and user context, with secrets and PII redacted.

### Inference for your design
- **Expose `propose_response_action` as a tool that only creates a pending proposal**, with an ID and a status of `pending_approval`. Approval happens out-of-band in your platform, by a human principal authenticated separately, never through an MCP tool the agent can call.
- **Do not rely on MCP elicitation as the approval gate.** A bring-your-own-LLM host controls the elicitation UI and could auto-answer it. The spec makes host confirmation only a client SHOULD.
- **Expose no tools that set scores or thresholds at all.**
- **Return untrusted strings only inside typed `structuredContent` fields**, clearly marked as data.

---

## 4. Official Python SDK

- **Package:** `mcp` on PyPI. The latest is **2.3.0, released Oct 2, 2026** (https://pypi.org/project/mcp/).
- **Install:** `uv add "mcp[cli]"` or `pip install "mcp[cli]"`. Requires Python 3.11+ (https://github.com/modelcontextprotocol/python-sdk).
- **v2 changes from v1:**
  - **"FastMCP is now MCPServer"**, imported with `from mcp.server import MCPServer`. The decorator API carries over (https://py.sdk.modelcontextprotocol.io/whats-new/).
  - "v2 implements the 2026-07-28 revision, and it serves **both** revisions at once" (https://py.sdk.modelcontextprotocol.io/v2/llms-full.txt).
  - Older tutorials using `from mcp.server.fastmcp import FastMCP` are v1.

**Quickstart, verbatim** (https://github.com/modelcontextprotocol/python-sdk, and identical on https://pypi.org/project/mcp/):
```python
from mcp.server import MCPServer

mcp = MCPServer("Demo")

@mcp.tool()
def add(a: int, b: int) -> int:
    """Add two numbers."""
    return a + b
```

**Typed inputs** (https://py.sdk.modelcontextprotocol.io/servers/tools/index.md):
```python
from mcp.server import MCPServer
from mcp.types import ToolAnnotations
from pydantic import Field
from typing import Annotated, Literal
...
@mcp.tool(
    title="Search the catalog",
    annotations=ToolAnnotations(read_only_hint=True, open_world_hint=False),
)
...
limit: Annotated[int, Field(ge=1, le=50, description="Maximum number of results.")] = 10,
```
- Per the docs, out-of-range input "is rejected before the function runs".
- The docs say annotations "are hints, not security."

**Typed outputs** (https://py.sdk.modelcontextprotocol.io/servers/structured-output/index.md):
- "the return type annotation is the output schema."
- Pydantic `BaseModel`, `TypedDict`, dataclasses and `dict[str, …]` are emitted unwrapped. Scalars and lists are wrapped as `{"result": …}`.
- "Return values are validated against the output schema before they leave the server." On failure the client gets `is_error=True`.
- `@mcp.tool(structured_output=True)` turns a non-schema-able return type into an import-time error. **Inference:** use this for your versioned output types.

**Running the server, verbatim** (https://py.sdk.modelcontextprotocol.io/run/index.md):
```python
if __name__ == "__main__":
    mcp.run()                                         # stdio (default)

if __name__ == "__main__":
    mcp.run(transport="streamable-http", port=3001)   # http://127.0.0.1:3001/mcp
```
- Transport options (`host`, `port`, `streamable_http_path`, `json_response`, `stateless_http`, `transport_security`) are keyword arguments to `run()`, not to the constructor.
- **Caveat:** with `json_response=True`, "Progress and per-call log notifications are dropped."
- **Unclear:** whether `stateless_http` affects only legacy clients. The v2 notes say it "only affects how 2025-era clients are served."
- **For details I did not read in full**, check these pages directly: progress (`ctx.report_progress()`), authorization (https://py.sdk.modelcontextprotocol.io/run/authorization/index.md), and deployment (https://py.sdk.modelcontextprotocol.io/run/deploy/index.md).
- **Caveat on quotes:** my SDK quotes came through a page summarizer. Code blocks were returned verbatim, but surrounding prose may be lightly paraphrased.

---

## 5. Versioning and compatibility for tools

**What the spec states:**
- Protocol versioning is per request:
  - Unsupported versions get `UnsupportedProtocolVersionError` (-32022) with a `supported` list.
  - Extensions are negotiated through capabilities.
  - If one side lacks an extension, the other "**MUST** either revert to core protocol behavior or reject the request."

  Source: https://modelcontextprotocol.io/specification/2026-07-28/basic/versioning.md
- The feature lifecycle policy gives Active, Deprecated and Removed states with a minimum 12-month deprecation window. **It covers spec features, not your tools** (https://modelcontextprotocol.io/community/feature-lifecycle.md).
- **The spec has no normative guidance on versioning individual tools or evolving their schemas.** The only mechanisms are:
  - `notifications/tools/list_changed`, delivered via `subscriptions/listen`.
  - `ttlMs` and `cacheScope` on `tools/list`.
  - Deterministic ordering.
  - Tool-name rules that allow `.` and `_`. The spec's example names include `DATA_EXPORT_v2`.

  Sources: https://modelcontextprotocol.io/specification/2026-07-28/server/tools.md and https://modelcontextprotocol.io/specification/2026-07-28/changelog.md
- Clients "**SHOULD** validate structured results against" `outputSchema`, so a breaking output change can fail at the client (https://modelcontextprotocol.io/specification/2026-07-28/server/tools.md).
- OWASP recommends that clients hash-pin tool definitions and re-review them on change. Any definition change, even a compatible one, may therefore trigger re-approval in security-conscious hosts (https://cheatsheetseries.owasp.org/cheatsheets/MCP_Security_Cheat_Sheet.html).

**My inference (not stated in the spec):**
- **Additive changes are safe:** new optional input properties, and new optional output fields if the `outputSchema` does not set `additionalProperties: false`.
- **Breaking changes should ship as a new tool name**, such as `get_findings_v2`. Keep the old tool alongside it, emit `list_changed`, and mark the old one deprecated in its `description`.
- **Include an explicit `schema_version` field** in every `structuredContent` payload, mirroring your library's typed versioned outputs.
- **Note the tension with strict input schemas.** Strict inputs (`additionalProperties: false`) mean a client sending a newer field to an older server gets a validation error.
- **Keep handles (case IDs) stable across tool versions.**

---

**Main uncertainties:**
- The maturity of the Tasks extension (described as beta, not confirmed in the spec).
- Python SDK details I could not read in full: progress API, auth helpers, and exact `stateless_http` semantics.
- Whether hosts honor `structuredContent` and `outputSchema` uniformly. Host support varies; see https://modelcontextprotocol.io/extensions/client-matrix.md.
