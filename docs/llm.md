# Choosing the LLM of a tenant (v0.23.8)

NGVM speaks to any OpenAI-compatible endpoint (vLLM, SGLang, a cloud service): the model is the
tenant's choice. A client may refuse a model of some origin, or want one it already approved. What
changes from one model to another is how it reasons before answering: a reasoning model writes a
long chain of thought before its JSON, many times slower for the short answers NGVM asks for. Since
v0.23.8 one setting, `reasoning`, is sent the way each family takes it. Design: LLD triage §7.0.

## 1. Settings

CI/CD variables of the group or of the tenant project (passed to the cluster by `deploy-k8s`), or
`llm` in `settings.yaml`:

| Variable | Setting | Values |
| --- | --- | --- |
| `NGVM_LLM_ENABLED` | `llm.enabled` | `true` once the endpoint answers |
| `NGVM_LLM_BASE_URL` | `llm.base_url` | the endpoint(s), `https://llm.lab.example.org/v1` or `http://192.0.2.103:8000/v1`; several comma-separated (LLD triage §7.1); `http` only to an internal host (below) |
| `NGVM_LLM_MODEL` | `llm.model` | the model's name as the server serves it |
| `NGVM_LLM_FAMILY` | `llm.family` | `qwen3`, `gemma`, `gpt-oss`, `mistral`, `generic`; empty: found from the model's name |
| `NGVM_LLM_REASONING` | `llm.reasoning` | `off`, `low`, `medium`, `high`; empty: the model's default |
| `NGVM_LLM_THINKING` | `llm.thinking` | v0.23.7, Qwen3 only (`off`, `on`); `NGVM_LLM_REASONING` wins when both are set |

How each family takes the level:

| Family | Found in the name | Sent | `off` | `low`, `medium`, `high` |
| --- | --- | --- | --- | --- |
| `qwen3` | `qwen3` | `chat_template_kwargs.enable_thinking` | `false` | `true` |
| `gemma` | `gemma-4`, `gemma4` | `chat_template_kwargs.enable_thinking` | `false` | `true` |
| `gpt-oss` | `gpt-oss` | `reasoning_effort` | `low` (gpt-oss has no off) | the level |
| `mistral` | `mistral`, `magistral` | `reasoning_effort` | `none` | `high` |
| `generic` | anything else | nothing | - | - |

The limits of a run, in `llm.tasks` of `settings.yaml`: `max_calls` (300 questions per tenant run),
`parallel` (4 at a time, a free place given to the next rationale at once since v0.28.0),
`max_consecutive_errors` (3 errors in a row leave the LLM aside for the run) and `max_timeouts` (3
questions not answered in `llm.timeout_seconds`, consecutive or not, do the same, v0.28.0). A
question not answered in time is not asked again (v0.28.0): asked again, it waited as long each time.
The triage log says what the questions without an answer cost:
`LLM: 6 question(s) without an answer (6 not answered in time), 1080.0 s spent waiting for them`.

For the triage and the watch, `off` is the right level: the answers are short, the SSVC tables
decide (D4), and the guard checks every rationale. The job log says what each job received:
`LLM: enabled, base_url=…, model=…, family gpt-oss, reasoning off`.

## 2. Models known to work with NGVM

All under Apache 2.0, served by vLLM. The memory is the order of magnitude for the weights; the
context (`--max-model-len`) takes the rest.

| Model | Origin | Size | 16 GiB GPU (RTX A4000) | 128 GiB (DGX Spark) |
| --- | --- | --- | --- | --- |
| `openai/gpt-oss-20b` | United States | MoE 21B, 3.6B active | Yes, as published (MXFP4) | Yes |
| `openai/gpt-oss-120b` | United States | MoE 117B, 5.1B active | No | Yes |
| `mistralai/Mistral-Small-4-2603` | France | MoE 119B, 6.5B active | No | In 4 bits |
| Gemma 4 26B MoE (`google/gemma-4-…`) | United States | MoE 26B, 3.8B active | In 4 bits, short context | Yes |
| `Qwen/Qwen3-14B` (AWQ) | China | dense 14B | Yes | Yes |

The context matters for the chat more than for the triage: every question carries the definitions of
the tools offered and the answers already given (`docs/chat.md` §9a). On a 16 GiB card the KV cache
in 8 bits (`--kv-cache-dtype fp8`) takes half the room, which may allow `--max-model-len 32768` where
16384 was the most; vLLM says at start whether it fits (`Maximum concurrency for 32768 tokens per
request` at 1 or more), else it refuses to start and a smaller length is the answer.

The analysts' chat (Open WebUI, `docs/chat.md`) calls tools: vLLM must be started with the tool
parser of the family. The flags below are those of the vLLM recipes at the time of writing: check
them against the recipe of the vLLM version deployed.

| Family | vLLM flags |
| --- | --- |
| gpt-oss | `--tool-call-parser openai --enable-auto-tool-choice` |
| qwen3 | `--reasoning-parser qwen3 --tool-call-parser hermes --enable-auto-tool-choice` |
| mistral | `--tokenizer-mode mistral --config-format mistral --load-format mistral --tool-call-parser mistral --enable-auto-tool-choice` |
| gemma | the parser named in the vLLM recipe of Gemma 4 |

## 3. Changing the model

1. Start the new model on the inference server (or a second endpoint beside the first).
2. Set `NGVM_LLM_MODEL` (and `NGVM_LLM_BASE_URL` if it moved), and `NGVM_LLM_REASONING=off`, on
   the group or the tenant project; push the tenant project (`deploy-k8s`).
3. The LLM cache (`/data/llm-cache.json`) keys its answers by model: the first run with the new
   model asks everything once, the next ones only what changed.
4. Check, before telling the client:
   - the daily job log: `llm_fallbacks` (rationales the guard rejected) close to 0, and the line
     `LLM: <n> questions, …` with a reasonable time;
   - the chat: the questions of `tests/chat-questions.yaml` in Open WebUI, each answered with the
     tool it names;
   - a few rationales of ACT decisions (« Pourquoi la CVE-… est-elle en ACT sur … ? »).

The decisions do not depend on the model (D4): changing it changes the rationales, the SSVC inputs
estimated for CVEs without CVSS, the product matches it confirms, and the chat's answers.

## 4. The user forwarded by the chat (v0.23.11)

Open WebUI sends the user who asks (name, id, e-mail, role, headers `X-OpenWebUI-User-*`) with each
call to the tool server, which writes it in the audit journal (`get_audit`, v0.23.10). Open WebUI
sends the same headers with each call to the LLM endpoints. With a model the tenant runs, they stay
in its network. With a SaaS LLM, the provider receives the analysts' e-mails.

| Variable (`deploy-k8s`) | Chart value | Values |
| --- | --- | --- |
| `NGVM_CHAT_FORWARD_USER_INFO` | `chat.forwardUserInfo` | `true` (default), `false` |

With `false`, Open WebUI sends no user header: the journal reads `chat (user not forwarded)` for the
chat's calls. The validations on the review page keep their author (OIDC).

## 5. An LLM behind mutual TLS (v0.23.14)

A reverse proxy in front of the model may ask every client for a certificate
(`400 No required SSL certificate was sent` without one). NGVM then presents a certificate of its
own: a service certificate (usage `clientAuth`) from a CA the reverse proxy accepts, never a
person's.

| CI/CD variable (`deploy-k8s`) | Secret key | What |
| --- | --- | --- |
| `NGVM_LLM_CLIENT_CERT` (File) | `llm-client-cert` | the client certificate, PEM, with its intermediate CAs after it |
| `NGVM_LLM_CLIENT_KEY` (File, protected) | `llm-client-key` | its private key, PEM, without a passphrase |
| `NGVM_LLM_CA` (File) | `llm-ca` | the CA chain of the endpoint's server certificate (the company's CA) |

- **The triage** (daily run) reads them as files (`NGVM_LLM_CLIENT_CERT_FILE`,
  `NGVM_LLM_CLIENT_KEY_FILE`, `NGVM_LLM_CA_FILE`, set by the chart to `/secrets/…`). A key absent
  from the Secret: no certificate. In a GitLab pipeline without Kubernetes, the same three
  variables, of type File, name the files.
- **The chat**: Open WebUI cannot present a client certificate. With `NGVM_LLM_CLIENT_CERT` set,
  `deploy-k8s` sets `chat.llm.clientCert`: Open WebUI calls the LLM gateway of the namespace
  (`<tenant>-llm`, nginx), which presents the certificate, checks the endpoint's against `llm-ca`
  and passes the API key on. One `https` endpoint.
- The endpoint is often inside the company: its host in `NGVM_NO_PROXY` (the daily run would else
  go through the corporate proxy, which does not carry the client certificate to it).

Check the certificate from a machine of the cluster's network before deploying:

```bash
curl -s -o /dev/null -w '%{http_code}\n' --cert client.crt --key client.key --cacert ca.pem -H "Authorization: Bearer $LLM_API_KEY" https://llm.example.org/v1/models
```

