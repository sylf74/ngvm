# A development identity provider

Since v0.23.15. The chat, the review page of the alerts (where a validator also confirms the
actions asked in the chat) and the page of the remediation requests sign their users in with the
tenant's identity provider (OIDC, `docs/sign-in.md`). A platform for development may get no
client from the company's provider. With `NGVM_DEV_IDP_HOST`, `deploy-k8s` then runs a Keycloak in
the tenant's namespace, with a realm made for NGVM, and the sign-in uses it as it would the
company's.

**Never for production.** Its accounts are local, apart from the company's directory; its sign-in
page says DEVELOPMENT; `deploy-k8s` warns at each deployment. Without `NGVM_DEV_IDP_HOST` nothing is
deployed. With `NGVM_OIDC_ISSUER` set, `NGVM_DEV_IDP_HOST` is ignored: the company's provider wins.

## 1. Variables of the tenant project

| Key | Value | Options |
| --- | --- | --- |
| `NGVM_DEV_IDP_HOST` | Host of the Keycloak, e.g. `idp-dev.apps.example.org` | Visible |
| `NGVM_DEV_IDP_USERS` | The accounts, `e-mail:group` comma-separated, group `readers`, `validators` or `admins`, e.g. `ana@example.org:admins,bob@example.org:validators` | Visible |
| `NGVM_DEV_IDP_STORAGE_CLASS` | Optional: storage class of its volume (1 GiB), else the cluster's default | Visible |
| `NGVM_DEV_IDP_TLS_SECRET` | Optional: an existing certificate (Secret of type TLS) for its host | Visible |
| `NGVM_DEV_IDP_PORTAL` | Optional (v0.35.1), `true` in one tenant: this Keycloak signs in to the portal's Grafana too (§5) | Visible |
| `NGVM_OIDC_CA` | The CA of the ingress certificates when it is not public (cert-manager with a company CA): the chat and the review page check the provider's certificate | File |

Its ingress is the chat's: controller, class and cert-manager issuer (`NGVM_CHAT_INGRESS_*`,
`NGVM_CHAT_CLUSTER_ISSUER`, else `NGVM_INTAKE_*`). Its host resolves to the ingress controller like
the chat's.

## 2. What deploy-k8s does

1. `deploy/chat/dev_idp_values.py` makes the realm `ngvm-dev`:
   - the client `ngvm-<tenant>`: confidential, standard flow and PKCE (`S256`), redirect URIs of the
     chat (`/oauth/oidc/callback`), of the review page and of the remediation page
     (`/oauth2/callback`), a `groups` claim (group names, not paths) in the ID token, the access token
     and the userinfo;
   - the groups `ngvm-readers`, `ngvm-validators`, `ngvm-admins`; an account `admins` is in
     `ngvm-validators` and `ngvm-admins`;
   - the accounts: e-mail verified, a temporary password to change at the first sign-in (12
     characters at least), registration and password reset off, brute force protection on.
2. The admin's password (`dev-idp-admin-password`), the client's secret (`dev-idp-client-secret`)
   and each account's first password (`dev-idp-password-<n>`, in the order of
   `NGVM_DEV_IDP_USERS`) are made once and kept in the Secret `ngvm-tenant`. None is printed: the
   job prints which key goes with which account.
3. The sign-in is set from it: issuer `https://<host>/realms/ngvm-dev`, client `ngvm-<tenant>`,
   readers, validators and admins the three groups, provider reached through the ingress
   (`NGVM_OIDC_IN_CLUSTER`), button « NGVM DEV ».
4. The chart runs Keycloak (`devIdp.image`, `quay.io/keycloak/keycloak:26.4`), `start
   --import-realm`, an H2 file database on its volume (kept when the release is removed). Only
   `/realms/` and `/resources/` are published; the admin console stays inside the cluster.

## 3. First sign-in of an account

```bash
NS=ngvm-lab
kubectl -n $NS get secret ngvm-tenant -o jsonpath='{.data.dev-idp-password-0}' | base64 -d; echo
```

Give it to its owner by a safe channel; the first sign-in asks for a new password.

## 4. Changes

One Keycloak per tenant: an account of `via`'s does not exist in `lab`'s. The realm is imported at
the first start only: an existing realm is left as it is, its accounts with it — the volume and its
H2 base outlive the deployments (`Realm 'ngvm-dev' already exists. Import skipped`).

**An account added to `NGVM_DEV_IDP_USERS` (v0.29.5).** After each deployment, a Job of the chart
(`<release>-idp-dev-accounts-<revision>`, v0.35.1; before, `deploy-k8s` itself, in the Keycloak pod)
waits for Keycloak, then runs a script made from the variable (kcadm, the passwords from the Secret,
none in the script): an account of the variable the realm lacks is created, with its temporary
password (`dev-idp-password-<n>`) and its groups; every existing account is left as it is, its
password and groups included, one made in the console too; the Job's log says what it created and
which accounts of the realm the variable does not name. Removing an account from the variable does
not delete it: the console does.

```bash
NS=ngvm-lab
kubectl -n $NS logs -l app.kubernetes.io/component=idp-dev-accounts --tail=20
```

The admin console's user is `admin` (realm `master`), not an e-mail. The volume is a
`local-path` one at work: it lives on one node; keep a copy of the base now and then:

```bash
NS=ngvm-lab
kubectl -n $NS exec deploy/$NS-idp-dev -- tar czf - -C /opt/keycloak/data h2 > ~/idp-dev-$NS-$(date +%Y%m%d).tgz
```

To change an account, either the admin console:

```bash
NS=ngvm-lab
kubectl -n $NS get secret ngvm-tenant -o jsonpath='{.data.dev-idp-admin-password}' | base64 -d; echo
kubectl -n $NS port-forward $(kubectl -n $NS get pod -l app.kubernetes.io/component=idp-dev -o name) 8080:8080
```

then <http://localhost:8080/admin>, user `admin`; or start again from `NGVM_DEV_IDP_USERS` (the
accounts' passwords are lost):

```bash
NS=ngvm-lab
kubectl -n $NS scale deploy -l app.kubernetes.io/component=idp-dev --replicas=0
kubectl -n $NS delete pvc -l app.kubernetes.io/component=idp-dev
```

then run `deploy-k8s` again.

## 5. Sign-in to the portal's Grafana (v0.35.1)

One portal serves every tenant, so **one** development Keycloak signs its readers in. Its accounts
then see the dashboards of every tenant the portal's reading role reads: choose the Keycloak, and its
accounts, with that in mind.

1. In that tenant project, `NGVM_DEV_IDP_PORTAL` = `true`, with `NGVM_GRAFANA_URL` the portal's
   Grafana (`https://portal.apps.example.org`); run `deploy-k8s`. The accounts' Job makes the client
   `ngvm-portal` (redirect `https://<host>/login/generic_oauth`), its secret kept in the Secret
   `ngvm-tenant`, key `dev-idp-portal-secret`.
2. Copy that secret, and the CA of the ingress (`NGVM_OIDC_CA`), into the portal's namespace. Nothing
   is shown:

   ```bash
   NS=ngvm-lab
   kubectl -n ngvm-portal create secret generic portal-portal-oidc \
     --from-file=oidc-client-secret=<(kubectl -n $NS get secret ngvm-tenant -o jsonpath='{.data.dev-idp-portal-secret}' | base64 -d) \
     --from-file=ca.crt=<(kubectl -n $NS get secret ngvm-tenant -o jsonpath='{.data.oidc-ca}' | base64 -d)
   ```

3. Turn the sign-in on, from a checkout of the portal's version:

   ```bash
   helm upgrade portal deploy/charts/ngvm-portal -n ngvm-portal --reset-then-reuse-values \
     --set grafana.oidc.enabled=true --set grafana.oidc.clientId=ngvm-portal \
     --set grafana.oidc.issuerUrl=https://idp-dev.apps.example.org/realms/ngvm-dev \
     --set grafana.oidc.caSecret=portal-portal-oidc --set grafana.oidc.inCluster=true \
     --set 'grafana.oidc.viewers={ngvm-readers,ngvm-validators}' \
     --set 'grafana.oidc.admins={ngvm-admins}' --wait --timeout 10m
   ```

The sign-in page of Grafana then shows "Sign in with SSO" beside the password of `admin`, which still
works. An account in none of the groups is refused.

## 6. Moving to the company's provider

Ask for a client as in `docs/sign-in.md` §1, set `NGVM_OIDC_ISSUER`, `NGVM_OIDC_CLIENT_ID`,
`NGVM_OIDC_CLIENT_SECRET` and the groups, remove `NGVM_DEV_IDP_*`, run `deploy-k8s`. Then remove
the Keycloak's volume (§4). Nothing else changes in NGVM.

## 7. Troubleshooting

| Symptom | Cause | Fix |
| --- | --- | --- |
| Chat: « Invalid redirect URI » | The chat's host changed after the first start | v0.37.2: the next deployment sets the client's addresses again (job `…-accounts-<n>`); before, §4: the admin console |
| Chat or review page do not start: certificate verify failed on the issuer | The ingress certificate is signed by a private CA | `NGVM_OIDC_CA` (File) |
| Keycloak pod not ready for minutes | First start: Keycloak builds itself, then imports the realm | Wait; `kubectl logs` shows `Realm 'ngvm-dev' imported` |
| « Account is not fully set up » | The first password was not changed | Sign in through the chat, which asks for a new one |
| `WARN … account … not created` in the log of the accounts' Job | Keycloak refused it; its reason is the line above | Correct the variable, run `deploy-k8s` again |
| Asked to "Update Account Information" at the first sign-in (before v0.35.1) | The last name `(dev)` of the account, refused by Keycloak | Write a last name without parentheses |
