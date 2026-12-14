# Relay of the public sources (v0.23.4)

Topology R of [`docs/hld/proposals/intel-placement.md`](../../docs/hld/proposals/intel-placement.md):
everything stays on premises (the radar, the shared service, the LLM, the data), and the requests to
the public sources go through one small cloud instance. For the corporate proxy it is ordinary HTTPS
to one domain; the instance reaches only the hosts listed.

```
https://relay.example.org/www.cisa.gov/<path>               -> https://www.cisa.gov/<path>
https://relay.example.org/raw.githubusercontent.com/<path>  -> https://raw.githubusercontent.com/<path>
```

- **Not a forward proxy, not a tunnel**: no CONNECT, no destination outside `hosts`, GET and HEAD only.
- **Its own token**: header `X-NGVM-Relay-Token`, generated on the instance, removed before the
  request goes upstream and from Caddy's log. Requests from outside `allowed_ips` get 403.
- **No credentials through it**: a request carrying `Authorization` or `X-Apikey` is refused (400).
  GTI, Microsoft Graph, Teams, the LLM go direct or through the corporate proxy. NGVM never sends
  them to the relay anyway.
- **Declared to the SOC** with the list of hosts (`terraform output next_steps`).

## Deploy (Scaleway)

```bash
cd deploy/relay
```

```bash
cp terraform.tfvars.example terraform.tfvars
```

Set `domain`, `allowed_ips` (the corporate egress addresses), `admin_ips`, then, with
`SCW_ACCESS_KEY` and `SCW_SECRET_KEY` in the environment:

```bash
terraform init && terraform apply
```

Create the DNS record shown, wait for the first boot, read the token
(`terraform output next_steps`).

## Tenants

CI/CD variables of the group of the tenants (or of a tenant):

| Variable | Value |
| --- | --- |
| `NGVM_RELAY_URL` | `https://relay.example.org` |
| `NGVM_RELAY_HOSTS` | the hosts of `hosts`, comma-separated (the output gives them) |
| `NGVM_RELAY_TOKEN` | the token, masked |
| `NGVM_HTTPS_PROXY` | when the relay itself is reached through the corporate proxy |

Kubernetes: `deploy-k8s` puts them into the tenant's Secret and values; GitLab mode: the jobs read
them from the environment. Then `via check-sources` shows the route of each source
(`[relay www.cisa.gov]`); a host not listed goes direct (`[direct …]`).

## Another host

Add it to `hosts` (and to `NGVM_RELAY_HOSTS`), then `terraform apply`: the instance is rebuilt with
the new Caddyfile and keeps its address when `ip_address` is set. Or edit
`/opt/ngvm-relay/Caddyfile` on the instance and `podman-compose restart` (lost at the next rebuild).

## A relay that keeps hours

A relay stopped out of office hours to save its cost (v0.27.7) is fine if the tenant's runs keep
them too. The daily run checks the relay before reading any source: if it cannot be reached it
stops at once with one line, `ERROR the relay of the sources https://… cannot be reached
(ConnectTimeout …)`, rather than triage CVEs it knows nothing of. Give the tenant, in Europe/Paris:

| Variable | Example | What |
| --- | --- | --- |
| `NGVM_K8S_SCHEDULE` | `15 8 * * 1-5` | the daily run, once the relay is up, working days |
| `NGVM_WATCH_SCHEDULE` | `*/10 8-18 * * 1-5` | the watch, only while the relay is up |

A public holiday has no cron: `NGVM_K8S_SUSPEND=true` the day before, or let the run stop and say
why. With the shared intelligence service (`NGVM_INTEL_URL`) the records come from it, and the relay
is no longer checked first: a list it cannot read is a warning.

**The shared intelligence service out of the relay's hours (v0.34.1).** The service is the one that
goes through the relay, all day. Out of the relay's hours it no longer tries the sources one after
the other: its refreshes (the copy of OSV, the GTI search) are skipped in one line, `intel: relay
https://… unreachable (ConnectTimeout): OSV refresh skipped, tried again in 30 minutes`, and tried
again every 30 minutes until the relay answers; the records it holds in its cache are still
answered, the others come with one note, `WARN relay … unreachable: N records not fetched`, and the
list of new CVEs (the chat) answers 503 with the same reason. So, in the order of the day:

1. the relay starts (e.g. 07:45 Europe/Paris, working days);
2. the shared service refreshes within 30 minutes, nothing to do;
3. the collectors' fetches and the tenants' daily runs after it (e.g. `15 8 * * 1-5`), the watches
   within the relay's hours (`*/10 8-18 * * 1-5`).

A daily run of a tenant that reads its records from the shared service while the relay is off does
not fail: the records in the service's cache are used, the others are listed in the step's
warnings, and the next run fetches them.
