"""Check the first generating WebSocket requests from stock and restricted.

Pass the response.create frames from a controlled loopback endpoint, using
the same model catalog and task. Pass the two actual workspace roots so only
the known path difference is normalized. Never save authentication headers.
"""
import json
import sys
from pathlib import Path


def check(stock, restricted, stock_root, restricted_root):
    for body in (stock, restricted):
        assert body["type"] == "response.create" and body.get("generate", True)
        assert body["input"][0]["type"] == "additional_tools"
        assert body["input"][1]["role"] == "developer"
        assert body["input"][-2]["role"] == body["input"][-1]["role"] == "user"
        assert all(i["role"] == "developer" for i in body["input"][2:-2])
    # A prewarm continuation can refer to an empty, non-generating request.
    skip = {"client_metadata", "input", "prompt_cache_key", "previous_response_id"}
    settings = {k: v for k, v in stock.items() if k not in skip}
    assert settings == {k: v for k, v in restricted.items() if k not in skip}
    print("Matching settings", settings)
    for i in (1, -1):
        assert stock["input"][i]["content"] == restricted["input"][i]["content"]
    context = stock["input"][-2]["content"][0]["text"]
    assert context.startswith("<environment_context>") and stock_root in context
    assert context.replace(stock_root, restricted_root) == restricted["input"][-2]["content"][0]["text"]
    print("Matching base instructions, environment and user input")
    for key in ("guardian_credits_requested", "ws_request_header_x_openai_internal_codex_responses_lite"):
        assert stock["client_metadata"].get(key) == restricted["client_metadata"].get(key)
    for body in (stock, restricted):
        meta = json.loads(body["client_metadata"]["x-codex-turn-metadata"])
        for key in ("thread_source", "turn_trigger", "sandbox_mode", "reasoning_effort"):
            assert key in meta
        stable = {k: v for k, v in meta.items() if not k.endswith("_id")
                  and k not in {"turn_started_at_unix_ms", "predecessor_response_ids"}}
        if body is stock:
            expected = stable
        else:
            assert stable == expected
    print("Matching turn metadata after removing identifiers and time", expected)
    tools = restricted["input"][0]["tools"]
    assert len(tools) == 1 and tools[0]["name"] == "functions"
    names = [t["name"] for t in tools[0]["tools"]]
    assert names and all(n.startswith("restricted_") for n in names)
    print("Restricted functions", names)


if __name__ == "__main__":
    _, native, limited, native_root, limited_root = sys.argv
    check(json.loads(Path(native).read_text()), json.loads(Path(limited).read_text()),
          native_root, limited_root)
