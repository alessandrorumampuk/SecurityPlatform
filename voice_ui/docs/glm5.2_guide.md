# 📖 GLM 5.2 Integration & Configuration Guide

This guide explains how to configure **OpenCode CLI** (`opencode`) to use **GLM 5.2 FP8** (700B MoE Reasoning Model) through the in-cluster **LiteLLM Gateway**, which provides per-user virtual keys, budget limits, rate limits, and usage tracking.

For detailed throughput metrics, latency scaling, and hardware evaluation details, please refer to the [GLM-5.2-FP8 Performance & Benchmark Report](file:///Users/Henrykoo/Documents/GovTech/THKMesh/k8s/docs/glm-52-performance-report.md).

---

## 🚪 1. Access via LiteLLM Gateway

The GLM 5.2 FP8 model runs on the in-cluster vLLM. Direct vLLM access uses a **single shared API key** — anyone with the key has unrestricted access and there is no way to track per-user spend or revoke one user without affecting everyone.

For all users (developers, admins, customers), route requests through the **LiteLLM Gateway**. Each user gets their own **virtual key** with budget limits, rate limits, and usage tracking.

> [!NOTE]
> The underlying vLLM endpoint is **not** exposed publicly for direct user access. All traffic flows through the LiteLLM gateway.

### Architecture

```
   User's OpenCode (Alice)              User's OpenCode (Bob)
         │                                    │
         │ Authorization: Bearer sk-alice...  │ Authorization: Bearer sk-bob...
         ▼                                    ▼
   ┌─────────────────────────────────────────────────┐
   │  LiteLLM Gateway                                │
   │  • Tracks spend per key                          │
   │  • Enforces budgets + rate limits               │
   │  • Logs every request                            │
   └─────────────────────┬───────────────────────────┘
                         │ Authorization: Bearer <vllm-key>
                         ▼
        In-cluster vLLM GLM-5.2 (internal only)
```

### Model name mapping

Two model names appear in this setup — don't confuse them:

| Name | Where it appears | What it means |
|------|------------------|---------------|
| `glm-5.2` | User-facing (OpenCode config, dashboard) | The **virtual model name** clients use to call the gateway. Defined in `deployments/litellm/05-litellm-config.yaml` as `model_name`. |
| `openai/GLM-5.2-FP8` | LiteLLM config only (internal) | Tells LiteLLM which upstream provider (`openai`-compatible) and which upstream model (`GLM-5.2-FP8`, the vLLM `--served-model-name`) to route to. Users **never** type this. |

So in the user's OpenCode config, the model id is `glm-5.2` — **not** `GLM-5.2-FP8` and **not** `openai/GLM-5.2-FP8`.

---

### Step 1. Admin creates a virtual key for the user

Log into the dashboard at `https://litellm.pkc.pub/ui/` (credentials in `deployments/litellm/07-litellm-deployment.yaml`), go to **Virtual Keys, then + Create Key**, and set:

- **User ID:** e.g. `alice-developer`
- **Key Alias:** e.g. `alice-opencode`
- **Max Budget:** e.g. `$20.00` (monthly spend cap)
- **Models:** `glm-5.2`
- **RPM Limit:** e.g. `60` (requests per minute)

Or via API (retrieve the master key first with
`kubectl -n litellm get secret litellm-secret -o jsonpath='{.data.LITELLM_MASTER_KEY}' | base64 -d`):

```bash
curl -X POST https://litellm.pkc.pub/key/generate \
  -H "Authorization: Bearer <your-litellm-master-key>" \
  -H "Content-Type: application/json" \
  -d '{
    "user_id": "alice-developer",
    "key_alias": "alice-opencode",
    "max_budget": 20.0,
    "models": ["glm-5.2"],
    "rpm_limit": 60
  }'
```

The response returns a `"key": "sk-..."` value — **give this to the user** (and only the user).

### Step 2. User configures OpenCode

The user creates `~/.config/opencode/opencode.json` on their machine:

```json
{
  "$schema": "https://opencode.ai/config.json",
  "model": "litellm/glm-5.2",
  "small_model": "litellm/glm-5.2",
  "provider": {
    "litellm": {
      "npm": "@ai-sdk/openai-compatible",
      "name": "LiteLLM AI Gateway",
      "options": {
        "baseURL": "https://litellm.pkc.pub/v1",
        "apiKey": "sk-<their-virtual-key-from-step-1>"
      },
      "models": {
        "glm-5.2": {
          "name": "GLM 5.2 FP8",
          "limit": {
            "context": 1000000,
            "output": 4096
          },
          "reasoning": true,
          "interleaved": {
            "field": "reasoning_content"
          }
        }
      }
    }
  }
}
```

Then run `opencode chat` — done.

### Field Reference — what goes in each box

When setting up opencode on a **new computer**, every field below comes from this repo. Just copy them verbatim (the API key is the user's personal virtual key from Step 1):

| Field in opencode config | Value | Where it comes from |
|---|---|---|
| Provider id (`provider.litellm`) | `litellm` | Any string you pick — `litellm` matches the gateway name. |
| Provider display name (`name`) | `LiteLLM AI Gateway` | Free-form label shown in the model picker. |
| `npm` package | `@ai-sdk/openai-compatible` | Required — the gateway is OpenAI-compatible. |
| Base URL (`options.baseURL`) | `https://litellm.pkc.pub/v1` | The public Ingress for the LiteLLM gateway. |
| API key (`options.apiKey`) | `sk-<user-virtual-key>` | Per-user key minted by the admin in Step 1. **Never** the admin master key. |
| Model id (`models."glm-5.2"`) | `glm-5.2` | The `model_name` in `deployments/litellm/05-litellm-config.yaml`. |
| Model display name (`models.*.name`) | `GLM 5.2 FP8` | Free-form label. |
| Context window (`limit.context`) | `1000000` | The vLLM `--max-model-len 1000000` flag. |
| Output limit (`limit.output`) | `4096` | Cap we set for opencode responses. |
| `model` (top-level) | `litellm/glm-5.2` | Format is `<provider-id>/<model-id>`. |
| `small_model` (top-level) | `litellm/glm-5.2` | Same model used for lightweight tasks (titles, etc.). |

> [!NOTE]
> The `"reasoning": true` and `"interleaved": { "field": "reasoning_content" }` blocks are crucial. They instruct OpenCode that GLM 5.2 generates explicit reasoning tokens so it can render the thinking phase cleanly inside the chat interface.

> [!IMPORTANT]
> Do **not** use the built-in opencode `Z.AI` provider for this setup. The built-in `zai` provider points at `https://api.z.ai/api/paas/v4` (Zhipu's public cloud). Our GLM 5.2 FP8 runs on the in-cluster vLLM, reachable only through the LiteLLM gateway.

> [!TIP]
> To load the API key from the environment instead of hard-coding it, replace the `apiKey` value with `"{env:LITELLM_API_KEY}"` and `export LITELLM_API_KEY=sk-<your-virtual-key>` in your shell. To load it from a file, use `"{file:~/.secrets/litellm-key}"`.

### Step 3. Admin monitors usage

> [!NOTE]
> These commands require the **master admin key**. Retrieve it from the cluster:
> `kubectl -n litellm get secret litellm-secret -o jsonpath='{.data.LITELLM_MASTER_KEY}' | base64 -d`

```bash
# List all keys + their spend
curl https://litellm.pkc.pub/key/list \
  -H "Authorization: Bearer <your-litellm-master-key>"

# Get info for one user's key
curl "https://litellm.pkc.pub/key/info?key=sk-<user-key>" \
  -H "Authorization: Bearer <your-litellm-master-key>"

# Revoke a user's key
curl -X POST https://litellm.pkc.pub/key/block \
  -H "Authorization: Bearer <your-litellm-master-key>" \
  -H "Content-Type: application/json" \
  -d '{"key": "sk-<user-key>"}'
```

Or just open the **Dashboard, then Usage / Virtual Keys** tab for a visual view of per-user spend, request count, and token usage.

> [!TIP]
> The admin master key is **not** a normal usage key — it can create/revoke keys and bypasses budgets. Never give it to end users. Each user must get their own virtual key from Step 1.

### Quick Reference — Python / OpenAI SDK

For Python scripts using the `openai` package, here are all the values you need:

| Parameter | Value |
|---|---|
| `base_url` | `https://litellm.pkc.pub/v1` |
| `api_key` | `sk-<your-virtual-key>` (from Step 1) |
| `model` | `glm-5.2` |
| `max_tokens` | `4096` (max output) |
| Context window | `1000000` (1M tokens) |

```python
from openai import OpenAI

client = OpenAI(
    base_url="https://litellm.pkc.pub/v1",
    api_key="sk-<your-virtual-key>",
)

response = client.chat.completions.create(
    model="glm-5.2",
    messages=[{"role": "user", "content": "Hello, GLM!"}],
    max_tokens=4096,
)

print(response.choices[0].message.content)
```

> [!NOTE]
> GLM 5.2 is a reasoning model. The `response.choices[0].message.reasoning_content` field
> contains the model's internal thinking. To see it:
> ```python
> print(response.choices[0].message.reasoning_content)
> ```

---

## 🧪 2. Verification Commands

### Check Gateway Health (Curl)
Verify the LiteLLM gateway is reachable and routing to the model:
```bash
curl -s -H "Authorization: Bearer sk-<your-virtual-key>" https://litellm.pkc.pub/v1/models
```

### Launch Interactive Session
* To start **OpenCode**:
  ```bash
  opencode chat
  ```