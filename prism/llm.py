"""Pluggable model adapter.

PRISM runs end-to-end with the null adapter -- every deterministic pass, every
detector, and the whole Tier A oracle work with no model at all. The model is used
in exactly two places, both bounded:

  Pass 1 gap-fill : only for files where deterministic extraction produced
                    low-signal facts (unresolved calls, dense dynamic dispatch).
                    Cost is proportional to the *gap*, not to the repo.

  Pass 6 logic    : consumes an IR slice for one business flow, never source.
                    ~20-40k tokens per flow, 20-60 flows in a large repo.

Point this at Bedrock, Vertex, or the Anthropic API by setting PRISM_LLM and the
matching env vars, or subclass LLM and pass your own.
"""
from __future__ import annotations

import json
import os
from . import diagnostics as _D
import re
from dataclasses import dataclass
from typing import Any, Dict, List, Optional

EXTRACT_SYSTEM = """You are a security-semantics extractor, not a vulnerability hunter.
Describe the file in the given ontology. Do not judge, do not rank, do not speculate
about exploitability. Emit ONLY JSON matching the schema. Unknown fields: omit.

Schema:
{"sources":[{"kind":"...","expr":"...","line":0,"var":""}],
 "sinks":[{"kind":"...","callee":"...","expr":"...","line":0}],
 "flows":[{"source_expr":"...","sink_callee":"...","sanitizers":[],"line":0}],
 "guards":[{"kind":"...","mechanism":"...","line":0,"covers_function":""}],
 "unresolved":["callee names whose target could not be determined"]}

source kinds: http_param http_body http_header http_cookie http_path cli_arg env
  file_read db_read queue_msg rpc_arg llm_output tool_result retrieved_doc
  agent_memory intent_extra deeplink ipc websocket_msg unknown_external
sink kinds: sql nosql exec fs_path http_out template deserialize log response_body
  response_header redirect eval ldap xpath xml_parse mail_header prompt tool_invoke
  code_exec crypto_op session_write memory_write file_write
guard kinds: authn authz ownership csrf rate_limit input_validation output_encoding
  allowlist tenant_scope human_approval size_limit content_type_check origin_check
  idempotency
sanitizers: parameterized_query html_escape js_escape url_encode shell_quote
  path_canonicalize allowlist_check integer_cast ldap_escape crlf_strip schema_validate"""

LOGIC_SYSTEM = """You review a distilled business flow for logic-level security defects.
You are given the PRISM IR slice, never source code. Consider only:
  - authorization that ignores resource ownership, state, or limits
  - server trust in a client-supplied amount, limit, state or role
  - TOCTOU, double-spend, non-idempotent money or state operations
  - audit records that are missing, mutable, or forgeable
  - cross-table invariant violations (debit without credit, partial commit)

Emit ONLY JSON: {"findings":[{"class_id":49,"title":"","detail":"","confidence":0.0,
"invariant":"a property test that would falsify this","remediation":""}]}
Return an empty list if the flow is sound. Do not restate the IR."""


class LLM:
    """Base adapter. Subclass and implement one transport attempt per call."""
    name = "base"
    # Retry ownership belongs to ModelWorker/ModelGate so every provider
    # boundary crossing has its own durable model_calls row.
    transport_attempts_per_complete = 1

    def complete(self, system: str, user: str, max_tokens: int = 2000) -> str:
        raise NotImplementedError

    def json(self, system: str, user: str, max_tokens: int = 2000) -> Dict[str, Any]:
        raw = self.complete(system, user, max_tokens)
        return parse_json(raw)


class NullLLM(LLM):
    """Default. Makes the whole pipeline deterministic and offline-capable."""
    name = "null"

    def complete(self, system: str, user: str, max_tokens: int = 2000) -> str:
        return "{}"


class AnthropicLLM(LLM):                                    # pragma: no cover
    name = "anthropic"

    def __init__(self, model: str = "claude-sonnet-4-6", api_key: Optional[str] = None):
        import anthropic
        self.client = anthropic.Anthropic(
            api_key=api_key or os.environ.get("ANTHROPIC_API_KEY"),
            max_retries=0)
        self.model = model

    def complete(self, system: str, user: str, max_tokens: int = 2000) -> str:
        r = self.client.messages.create(
            model=self.model, max_tokens=max_tokens, system=system,
            messages=[{"role": "user", "content": user}])
        return "".join(b.text for b in r.content if getattr(b, "type", "") == "text")


class OpenAILLM(LLM):                                       # pragma: no cover
    """OpenAI / GPT. Was the one declared provider with no adapter at all."""
    name = "openai"

    def __init__(self, model: str = "gpt-4o", api_key: Optional[str] = None,
                 base_url: Optional[str] = None):
        import openai
        self.client = openai.OpenAI(
            api_key=api_key or os.environ.get("OPENAI_API_KEY"),
            base_url=base_url or os.environ.get("OPENAI_BASE_URL") or None,
            max_retries=0)
        self.model = model

    def complete(self, system: str, user: str, max_tokens: int = 2000) -> str:
        r = self.client.chat.completions.create(
            model=self.model, max_tokens=max_tokens,
            messages=[{"role": "system", "content": system},
                      {"role": "user", "content": user}])
        return r.choices[0].message.content or ""


class BedrockLLM(LLM):                                      # pragma: no cover
    name = "bedrock"

    def __init__(self, model_id: str = "anthropic.claude-sonnet-4-6-v1:0",
                 region: Optional[str] = None):
        import boto3
        from botocore.config import Config
        self.client = boto3.client("bedrock-runtime",
                                   region_name=region or os.environ.get(
                                       "AWS_REGION", "us-east-1"),
                                   config=Config(retries={
                                       "total_max_attempts": 1,
                                       "mode": "standard",
                                   }))
        self.model_id = model_id

    def complete(self, system: str, user: str, max_tokens: int = 2000) -> str:
        body = json.dumps({"anthropic_version": "bedrock-2023-05-31",
                           "max_tokens": max_tokens, "system": system,
                           "messages": [{"role": "user", "content": user}]})
        r = self.client.invoke_model(modelId=self.model_id, body=body)
        d = json.loads(r["body"].read())
        return "".join(b.get("text", "") for b in d.get("content", []))


class VertexLLM(LLM):                                       # pragma: no cover
    name = "vertex"

    def __init__(self, model: str = "claude-sonnet-4-6@20250101",
                 project: Optional[str] = None, region: str = "us-east5"):
        from anthropic import AnthropicVertex
        self.client = AnthropicVertex(
            project_id=project or os.environ.get("GOOGLE_CLOUD_PROJECT"),
            region=region, max_retries=0)
        self.model = model

    def complete(self, system: str, user: str, max_tokens: int = 2000) -> str:
        r = self.client.messages.create(model=self.model, max_tokens=max_tokens,
                                        system=system,
                                        messages=[{"role": "user", "content": user}])
        return "".join(b.text for b in r.content if getattr(b, "type", "") == "text")


class HTTPLLM(LLM):                                         # pragma: no cover
    """Generic OpenAI-compatible endpoint -- covers most internal gateways."""
    name = "http"

    def __init__(self, url: Optional[str] = None, model: Optional[str] = None,
                 headers: Optional[Dict[str, str]] = None):
        self.url = url or os.environ["PRISM_LLM_URL"]
        self.model = model or os.environ.get("PRISM_LLM_MODEL", "default")
        self.headers = headers or {}
        tok = os.environ.get("PRISM_LLM_TOKEN")
        if tok:
            self.headers.setdefault("Authorization", f"Bearer {tok}")

    def complete(self, system: str, user: str, max_tokens: int = 2000) -> str:
        import urllib.request
        payload = json.dumps({"model": self.model, "max_tokens": max_tokens,
                              "messages": [{"role": "system", "content": system},
                                           {"role": "user", "content": user}]}).encode()
        req = urllib.request.Request(
            self.url, data=payload,
            headers={"Content-Type": "application/json", **self.headers})
        with urllib.request.urlopen(req, timeout=120) as r:
            d = json.loads(r.read())
        if "choices" in d:
            return d["choices"][0]["message"]["content"]
        return "".join(b.get("text", "") for b in d.get("content", []))


def get_llm(spec: Optional[str] = None) -> LLM:
    spec = (spec or os.environ.get("PRISM_LLM", "null")).lower()
    try:
        if spec == "anthropic":
            return AnthropicLLM(os.environ.get("PRISM_LLM_MODEL", "claude-sonnet-4-6"))
        if spec == "bedrock":
            return BedrockLLM(os.environ.get("PRISM_LLM_MODEL",
                                             "anthropic.claude-sonnet-4-6-v1:0"))
        if spec in ("openai", "gpt"):
            return OpenAILLM(os.environ.get("PRISM_LLM_MODEL", "gpt-4o"))
        if spec == "vertex":
            return VertexLLM(os.environ.get("PRISM_LLM_MODEL", "claude-sonnet-4-6@20250101"))
        if spec == "http":
            return HTTPLLM()
    except Exception as e:
        _D.caught("llm", "adapter_unavailable", e, severity="degraded",
                  impact="facts_partial", affects=[spec],
                  remediation=f"LLM adapter {spec!r} could not be constructed; "
                              f"model-assisted passes are skipped. Deterministic "
                              f"analysis is unaffected.")
        print(f"[prism] LLM adapter '{spec}' unavailable ({type(e).__name__}); "
              f"falling back to null. All deterministic passes still run.")
    return NullLLM()


def parse_json(raw: str) -> Dict[str, Any]:
    if not raw:
        return {}
    raw = raw.strip()
    raw = re.sub(r"^```(?:json)?|```$", "", raw, flags=re.M).strip()
    try:
        return json.loads(raw)
    except Exception:
        m = re.search(r"\{.*\}", raw, re.S)
        if m:
            try:
                return json.loads(m.group(0))
            except Exception as e:
                _D.caught("llm", "model_output_unparseable", e, severity="degraded",
                          impact="facts_partial",
                          remediation="Model returned output that is not JSON even "
                                      "after brace extraction; the response was "
                                      "discarded.")
                return {}
    _D.emit(_D.Diagnostic(
        component="llm", kind="model_output_not_json", severity="degraded",
        impact="facts_partial",
        message="Model response contained no JSON object.",
        remediation="The response was discarded; nothing was inferred from it."))
    return {}


# --------------------------------------------------------------------------- #
# Budget accounting -- the number that sells this internally
# --------------------------------------------------------------------------- #
@dataclass
class Budget:
    max_calls: int = 200
    max_tokens: int = 2_000_000
    calls: int = 0
    tokens_in: int = 0
    tokens_out: int = 0

    def can_spend(self, est: int) -> bool:
        return (self.calls < self.max_calls
                and self.tokens_in + self.tokens_out + est <= self.max_tokens)

    def record(self, tin: int, tout: int):
        self.calls += 1
        self.tokens_in += tin
        self.tokens_out += tout

    def summary(self) -> Dict[str, int]:
        return {"llm_calls": self.calls, "tokens_in": self.tokens_in,
                "tokens_out": self.tokens_out,
                "tokens_total": self.tokens_in + self.tokens_out}


def est_tokens(s: str) -> int:
    return max(1, len(s) // 4)
