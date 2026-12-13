# Compromised Packages - DO NOT INSTALL

Last updated: 2026-05-24

This is the authoritative list of packages and exact versions that have been
compromised in known supply-chain attacks. **Never install any of these.**

How the list is used:

- New dependency adoption goes through the security audit in
  [DEPENDENCY-POLICY.md](./DEPENDENCY-POLICY.md) (section 7). Before any
  package is added to `requirements.in` or `package.json`, the reviewer
  checks this list.
- The reviewer of a Renovate PR cross-checks it against this file. If a
  flagged version appears in a lockfile diff, block the PR.

If you find one of these already in `requirements.txt` / `requirements.in`
/ `package.json` / `package-lock.json`, treat it as an incident:

1. Stop. Do not pull, do not run, do not deploy.
2. Audit any environment that ever installed it for credential leaks
   (workstation, CI runner, container images, registry mirrors).
3. Rotate every credential reachable from that environment
   (SSH keys, cloud tokens, npm/PyPI publish tokens, deploy keys).
4. Open a security incident ticket; coordinate disclosure via
   `SECURITY.md`.

---

## Shai-Hulud worm wave (npm + PyPI)

The self-replicating Shai-Hulud worm wave compromised the packages and
versions below. Each entry is `package@versions`. **Do not install any
listed version.** Later non-compromised versions exist for some of these
packages but they require an explicit re-vetting through the
dependency audit before adoption.

### npm packages

#### `@mistralai/*`

- `@mistralai/mistralai@2.2.3`
- `@mistralai/mistralai@2.2.4`
- `@mistralai/mistralai-azure@1.7.2`
- `@mistralai/mistralai-azure@1.7.3`
- `@mistralai/mistralai-gcp@1.7.2`
- `@mistralai/mistralai-gcp@1.7.3`

#### `@tanstack/router-*` and `@tanstack/start-*` (full router + start family)

- `@tanstack/router-utils@1.161.11`, `@tanstack/router-utils@1.161.14`
- `@tanstack/router-core@1.169.5`, `@tanstack/router-core@1.169.8`
- `@tanstack/arktype-adapter@1.166.12`, `@tanstack/arktype-adapter@1.166.15`
- `@tanstack/eslint-plugin-router@1.161.9`, `@tanstack/eslint-plugin-router@1.161.12`
- `@tanstack/eslint-plugin-start@0.0.4`, `@tanstack/eslint-plugin-start@0.0.7`
- `@tanstack/history@1.161.9`, `@tanstack/history@1.161.12`
- `@tanstack/nitro-v2-vite-plugin@1.154.12`, `@tanstack/nitro-v2-vite-plugin@1.154.15`
- `@tanstack/react-router@1.169.5`, `@tanstack/react-router@1.169.8`
- `@tanstack/react-router-devtools@1.166.16`, `@tanstack/react-router-devtools@1.166.19`
- `@tanstack/react-router-ssr-query@1.166.15`, `@tanstack/react-router-ssr-query@1.166.18`
- `@tanstack/react-start@1.167.68`, `@tanstack/react-start@1.167.71`
- `@tanstack/react-start-client@1.166.51`, `@tanstack/react-start-client@1.166.54`
- `@tanstack/react-start-rsc@0.0.47`, `@tanstack/react-start-rsc@0.0.50`
- `@tanstack/react-start-server@1.166.55`, `@tanstack/react-start-server@1.166.58`
- `@tanstack/router-cli@1.166.46`, `@tanstack/router-cli@1.166.49`
- `@tanstack/router-devtools@1.166.16`, `@tanstack/router-devtools@1.166.19`
- `@tanstack/router-devtools-core@1.167.6`, `@tanstack/router-devtools-core@1.167.9`
- `@tanstack/router-generator@1.166.45`, `@tanstack/router-generator@1.166.48`
- `@tanstack/router-plugin@1.167.38`, `@tanstack/router-plugin@1.167.41`
- `@tanstack/router-ssr-query-core@1.168.3`, `@tanstack/router-ssr-query-core@1.168.6`
- `@tanstack/router-vite-plugin@1.166.53`, `@tanstack/router-vite-plugin@1.166.56`
- `@tanstack/solid-router@1.169.5`, `@tanstack/solid-router@1.169.8`
- `@tanstack/solid-router-devtools@1.166.16`, `@tanstack/solid-router-devtools@1.166.19`
- `@tanstack/solid-router-ssr-query@1.166.15`, `@tanstack/solid-router-ssr-query@1.166.18`
- `@tanstack/solid-start@1.167.65`, `@tanstack/solid-start@1.167.68`
- `@tanstack/solid-start-client@1.166.50`, `@tanstack/solid-start-client@1.166.53`
- `@tanstack/solid-start-server@1.166.54`, `@tanstack/solid-start-server@1.166.57`
- `@tanstack/start-client-core@1.168.5`, `@tanstack/start-client-core@1.168.8`
- `@tanstack/start-fn-stubs@1.161.9`, `@tanstack/start-fn-stubs@1.161.12`
- `@tanstack/start-plugin-core@1.169.23`, `@tanstack/start-plugin-core@1.169.26`
- `@tanstack/start-server-core@1.167.33`, `@tanstack/start-server-core@1.167.36`
- `@tanstack/start-static-server-functions@1.166.44`, `@tanstack/start-static-server-functions@1.166.47`
- `@tanstack/start-storage-context@1.166.38`, `@tanstack/start-storage-context@1.166.41`
- `@tanstack/valibot-adapter@1.166.12`, `@tanstack/valibot-adapter@1.166.15`
- `@tanstack/virtual-file-routes@1.161.10`, `@tanstack/virtual-file-routes@1.161.13`
- `@tanstack/vue-router@1.169.5`, `@tanstack/vue-router@1.169.8`
- `@tanstack/vue-router-devtools@1.166.16`, `@tanstack/vue-router-devtools@1.166.19`
- `@tanstack/vue-router-ssr-query@1.166.15`, `@tanstack/vue-router-ssr-query@1.166.18`
- `@tanstack/vue-start@1.167.61`, `@tanstack/vue-start@1.167.64`
- `@tanstack/vue-start-client@1.166.46`, `@tanstack/vue-start-client@1.166.49`
- `@tanstack/vue-start-server@1.166.50`, `@tanstack/vue-start-server@1.166.53`
- `@tanstack/zod-adapter@1.166.12`, `@tanstack/zod-adapter@1.166.15`

#### `@opensearch-project/*`

- `@opensearch-project/opensearch@3.6.2`

#### `@uipath/*` (entire UiPath family - 64+ compromised packages)

- `@uipath/docsai-tool@1.0.1`
- `@uipath/packager-tool-apiworkflow@0.0.19`
- `@uipath/packager-tool-workflowcompiler-browser@0.0.34`
- `@uipath/packager-tool-functions@0.1.1`
- `@uipath/agent.sdk@0.0.18`
- `@uipath/filesystem@1.0.1`
- `@uipath/admin-tool@0.1.1`
- `@uipath/llmgw-tool@1.0.1`
- `@uipath/access-policy-sdk@0.3.1`
- `@uipath/access-policy-tool@0.3.1`
- `@uipath/agent-sdk@1.0.2`
- `@uipath/agent-tool@1.0.1`
- `@uipath/aops-policy-tool@0.3.1`
- `@uipath/ap-chat@1.5.7`
- `@uipath/api-workflow-tool@1.0.1`
- `@uipath/apollo-core@5.9.2`
- `@uipath/apollo-react@4.24.5`
- `@uipath/apollo-wind@2.16.2`
- `@uipath/auth@1.0.1`
- `@uipath/case-tool@1.0.1`
- `@uipath/cli@1.0.1`
- `@uipath/codedagent-tool@1.0.1`
- `@uipath/codedagents-tool@0.1.12`
- `@uipath/codedapp-tool@1.0.1`
- `@uipath/common@1.0.1`
- `@uipath/context-grounding-tool@0.1.1`
- `@uipath/data-fabric-tool@1.0.2`
- `@uipath/flow-tool@1.0.2`
- `@uipath/functions-tool@1.0.1`
- `@uipath/gov-tool@0.3.1`
- `@uipath/identity-tool@0.1.1`
- `@uipath/insights-sdk@1.0.1`
- `@uipath/insights-tool@1.0.1`
- `@uipath/integrationservice-sdk@1.0.2`
- `@uipath/integrationservice-tool@1.0.2`
- `@uipath/maestro-sdk@1.0.1`
- `@uipath/maestro-tool@1.0.1`
- `@uipath/orchestrator-tool@1.0.1`
- `@uipath/packager-tool-bpmn@0.0.9`
- `@uipath/packager-tool-case@0.0.9`
- `@uipath/packager-tool-connector@0.0.19`
- `@uipath/packager-tool-flow@0.0.19`
- `@uipath/packager-tool-webapp@1.0.6`
- `@uipath/packager-tool-workflowcompiler@0.0.16`
- `@uipath/platform-tool@1.0.1`
- `@uipath/project-packager@1.1.16`
- `@uipath/resource-tool@1.0.1`
- `@uipath/resourcecatalog-tool@0.1.1`
- `@uipath/resources-tool@0.1.11`
- `@uipath/robot@1.3.4`
- `@uipath/rpa-legacy-tool@1.0.1`
- `@uipath/rpa-tool@0.9.5`
- `@uipath/solution-packager@0.0.35`
- `@uipath/solution-tool@1.0.1`
- `@uipath/solutionpackager-sdk@1.0.11`
- `@uipath/solutionpackager-tool-core@0.0.34`
- `@uipath/tasks-tool@1.0.1`
- `@uipath/telemetry@0.0.7`
- `@uipath/test-manager-tool@1.0.2`
- `@uipath/tool-workflowcompiler@0.0.12`
- `@uipath/traces-tool@1.0.1`
- `@uipath/ui-widgets-multi-file-upload@1.0.1`
- `@uipath/uipath-python-bridge@1.0.1`
- `@uipath/vertical-solutions-tool@1.0.1`
- `@uipath/vss@0.1.6`
- `@uipath/widget.sdk@1.2.3`

#### `@squawk/*` (entire Squawk family)

- `@squawk/airways@0.4.2`, `@squawk/airways@0.4.3`, `@squawk/airways@0.4.5`
- `@squawk/airport-data@0.7.4`, `0.7.5`, `0.7.7`
- `@squawk/airports@0.6.2`, `0.6.3`, `0.6.5`
- `@squawk/airspace@0.8.1`, `0.8.2`, `0.8.4`
- `@squawk/airspace-data@0.5.3`, `0.5.4`, `0.5.6`
- `@squawk/airway-data@0.5.4`, `0.5.5`, `0.5.7`
- `@squawk/fix-data@0.6.4`, `0.6.5`, `0.6.7`
- `@squawk/fixes@0.3.2`, `0.3.3`, `0.3.5`
- `@squawk/flight-math@0.5.4`, `0.5.5`, `0.5.7`
- `@squawk/flightplan@0.5.2`, `0.5.3`, `0.5.5`
- `@squawk/geo@0.4.4`, `0.4.5`, `0.4.7`
- `@squawk/icao-registry@0.5.2`, `0.5.3`, `0.5.5`
- `@squawk/icao-registry-data@0.8.4`, `0.8.5`, `0.8.7`
- `@squawk/mcp@0.9.1`, `0.9.2`, `0.9.4`
- `@squawk/navaid-data@0.6.4`, `0.6.5`, `0.6.7`
- `@squawk/navaids@0.4.2`, `0.4.3`, `0.4.5`
- `@squawk/notams@0.3.6`, `0.3.7`, `0.3.9`
- `@squawk/procedure-data@0.7.3`, `0.7.4`, `0.7.6`
- `@squawk/procedures@0.5.2`, `0.5.3`, `0.5.5`
- `@squawk/types@0.8.1`, `0.8.2`, `0.8.4`
- `@squawk/units@0.4.3`, `0.4.4`, `0.4.6`
- `@squawk/weather@0.5.6`, `0.5.7`, `0.5.9`

#### `@tallyui/*` (entire TallyUI family)

- `@tallyui/components@1.0.1`, `1.0.2`, `1.0.3`
- `@tallyui/connector-medusa@1.0.1`, `1.0.2`, `1.0.3`
- `@tallyui/connector-shopify@1.0.1`, `1.0.2`, `1.0.3`
- `@tallyui/connector-vendure@1.0.1`, `1.0.2`, `1.0.3`
- `@tallyui/connector-woocommerce@1.0.1`, `1.0.2`, `1.0.3`
- `@tallyui/core@0.2.1`, `0.2.2`, `0.2.3`
- `@tallyui/database@1.0.1`, `1.0.2`, `1.0.3`
- `@tallyui/pos@0.1.1`, `0.1.2`, `0.1.3`
- `@tallyui/storage-sqlite@0.2.1`, `0.2.2`, `0.2.3`
- `@tallyui/theme@0.2.1`, `0.2.2`, `0.2.3`

#### `@draftauth/*` and `@draftlab/*`

- `@draftauth/client@0.2.1`, `0.2.2`
- `@draftauth/core@0.13.1`, `0.13.2`
- `@draftlab/auth@0.24.1`, `0.24.2`
- `@draftlab/auth-router@0.5.1`, `0.5.2`
- `@draftlab/db@0.16.1`, `0.16.2`

#### `@taskflow-corp/*` and `@tolka/*`

- `@taskflow-corp/cli@0.1.24`, `0.1.25`, `0.1.26`, `0.1.27`, `0.1.28`, `0.1.29`
- `@tolka/cli@1.0.2`, `1.0.3`, `1.0.4`, `1.0.6`

#### `@supersurkhet/*`

- `@supersurkhet/cli@0.0.2`, `0.0.3`, `0.0.4`, `0.0.5`, `0.0.6`, `0.0.7`
- `@supersurkhet/sdk@0.0.2`, `0.0.3`, `0.0.4`, `0.0.5`, `0.0.6`, `0.0.7`

#### `@beproduct/*`

- `@beproduct/nestjs-auth@0.1.2` through `@beproduct/nestjs-auth@0.1.17` (inclusive), plus `0.1.19`

#### `@dirigible-ai/*` and `@ml-toolkit-ts/*`

- `@dirigible-ai/sdk@0.6.2`, `0.6.3`
- `@ml-toolkit-ts/preprocessing@1.0.2`, `1.0.3`
- `@ml-toolkit-ts/xgboost@1.0.3`, `1.0.4`
- `ml-toolkit-ts@1.0.4`, `1.0.5`

#### `@mesadev/*`

- `@mesadev/rest@0.28.3`
- `@mesadev/saguaro@0.4.22`
- `@mesadev/sdk@0.28.3`

#### Standalone packages

- `safe-action@0.8.3`, `safe-action@0.8.4`
- `cmux-agent-mcp@0.1.3`, `0.1.4`, `0.1.5`, `0.1.6`, `0.1.7`, `0.1.8`
- `nextmove-mcp@0.1.3`, `0.1.4`, `0.1.5`, `0.1.7`
- `git-git-git@1.0.8`, `1.0.9`, `1.0.10`, `1.0.12`
- `git-branch-selector@1.3.3`, `1.3.4`, `1.3.5`, `1.3.7`
- `agentwork-cli@0.1.4`, `0.1.5`
- `wot-api@0.8.1`, `0.8.2`, `0.8.4`
- `cross-stitch@1.1.3`, `1.1.4`, `1.1.6`
- `ts-dna@3.0.1`, `3.0.2`, `3.0.4`

### PyPI packages

- `mistralai@2.4.6`
- `guardrails-ai@0.10.1`

---

## Layered protections

No single check catches every way a package can arrive (`npm i`, a
`package.json` edit, transitive resolution). The layers are:

1. The dependency audit in [DEPENDENCY-POLICY.md](./DEPENDENCY-POLICY.md)
   runs before any new package is added to a lockfile, however the
   install is invoked.
2. CI dependency review (`.github/workflows/dependencies.yml` and
   `.github/workflows/security.yml`) checks lockfile diffs against the
   GitHub Advisory Database, which carries the Shai-Hulud entries
   (`GHSA-*`).
3. `pip-audit` and `npm audit` in `.github/workflows/supply-chain.yml`
   block on known-vulnerable versions in the locked set.
4. The cooldown (Renovate `minimumReleaseAge`, and the Python lock cutoff
   in `backend/lock-cutoff.txt`) keeps freshly published versions out
   while a compromise is still being discovered.

## Adding new entries

When a new compromised package is disclosed:

1. Append it to the right section above with the exact version(s).
2. Update [DEPENDENCY-POLICY.md](./DEPENDENCY-POLICY.md) if the
   disclosure changes the audit process.
3. If the package was ever in our lockfile (check
   `git log -p package-lock.json requirements*.txt | grep -E '<name>'`),
   follow the incident path at the top of this file.
