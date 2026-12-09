# Artifact Documentation

*Due in the `final-demo` branch*

**The TA will run this document.** If they cannot follow it, you lose points.

This document describes the complete EC528 final-demo artifact: the upstream
Keystone changes, the course-team integration work, and the experiments that
exercise the resulting external-JWT exchange pipeline.

The documentation lives in `ec528-fall26/keystone-ng`. The runnable Rust
implementation and live test live in the separate
[`millionsouls/keystone` repository](https://github.com/millionsouls/keystone),
branch `final-demo`. The course repository contains
patches and reports; it is not the code checkout used to run Cargo commands. The
final product and pull requests live in [Sponsor IAM Product](https://github.com/cloud-plane/iam). 

## 1. Architecture

### Goal and threat model

An application or CI job authenticated by an external identity provider
(IdP), such as Keycloak, should be able to exchange an external JWT for a
scoped Keystone access token using [RFC 8693](https://www.rfc-editor.org/rfc/rfc8693).
Keystone is the trust boundary: OpenStack services rely on its access tokens,
so an external assertion must not be trusted merely because it is a JWT.

The pipeline is designed to reject malformed requests, untrusted issuers,
wrong-audience tokens, unsafe algorithms, unmapped identities, replays, and
tokens that would outlive the assertion. Each check fails closed.

### Eight-stage exchange pipeline

| Stage | Check and security property | Issues | Work |
| --- | --- | --- | --- |
| 1. Request | Apply the per-client rate limit first; validate required RFC 8693 parameters and supported token types; return `issued_token_type` on success. | [cloud-plane/iam#945](https://github.com/cloud-plane/iam/issues/945), [#1354](https://github.com/cloud-plane/iam/issues/1354), [#1018](https://github.com/cloud-plane/iam/issues/1018) | [cloud-plane/iam#1575](https://github.com/cloud-plane/iam/pull/1575), merged |
| 2. Issuer | Select an enabled IdP configured for the requested domain before any key fetch. Keys come from that IdP's JWKS URL or OIDC discovery, never from a URL supplied by the token. | [cloud-plane/iam#945](https://github.com/cloud-plane/iam/issues/945), [#1018](https://github.com/cloud-plane/iam/issues/1018) | [cloud-plane/iam#1458](https://github.com/cloud-plane/iam/pull/1458), merged |
| 3. Token profile | Require the external profile's exact Keystone token-endpoint audience, short maximum lifetime, and `jti`; preserve native-token validation rules. | [cloud-plane/iam#945](https://github.com/cloud-plane/iam/issues/945), [#1355](https://github.com/cloud-plane/iam/issues/1355), [#1018](https://github.com/cloud-plane/iam/issues/1018) | [cloud-plane/iam#1560](https://github.com/cloud-plane/iam/pull/1560), merged |
| 4. Algorithm | Check the JWT algorithm against an explicit public-key allowlist before looking up a key. External profiles allow RS256 and ES256 by default; reject `none`, HMAC, and key/algorithm type mismatches. | [cloud-plane/iam#1636](https://github.com/cloud-plane/iam/issues/1636) | [cloud-plane/iam#1639](https://github.com/cloud-plane/iam/pull/1639) and [cloud-plane/iam#1642](https://github.com/cloud-plane/iam/pull/1642), merged |
| 5. Mapping | Apply the issuer-bound token-exchange mapping to verified claims. The mapping determines the Keystone identity and authorization; no matching rule means rejection. | [cloud-plane/iam#945](https://github.com/cloud-plane/iam/issues/945), [#1018](https://github.com/cloud-plane/iam/issues/1018) | [cloud-plane/iam#1622](https://github.com/cloud-plane/iam/pull/1622), merged |
| 6. Replay | Record `(domain, issuer, jti)` through assertion `exp` plus 60 seconds and reject a second use. Keep live entries when capacity is exhausted and fail with HTTP 503 rather than evicting one. | [cloud-plane/iam#1636](https://github.com/cloud-plane/iam/issues/1636) | [cloud-plane/iam#1640](https://github.com/cloud-plane/iam/pull/1640), merged |
| 7. Expiry | A newly issued token cannot outlive its input. General tokens without expiry receive a 15-minute default; service-grant expiry follows grant expiry, client maximum lifetime, then access-token lifetime. External JWTs still require their own `exp`. | [cloud-plane/iam#945](https://github.com/cloud-plane/iam/issues/945), [#1353](https://github.com/cloud-plane/iam/issues/1353) | [cloud-plane/iam#1459](https://github.com/cloud-plane/iam/pull/1459), [cloud-plane/iam#1616](https://github.com/cloud-plane/iam/pull/1616), and [cloud-plane/iam#1645](https://github.com/cloud-plane/iam/pull/1645); #1645 has no direct issue reference |
| 8. Orchestration | Keep native-token handling unchanged; only attempt external validation when the native validator cannot decode the subject token. Verify, map, record replay state, hydrate identity, then issue a scoped, signed token with a fresh `jti`. | [cloud-plane/iam#945](https://github.com/cloud-plane/iam/issues/945), [#1018](https://github.com/cloud-plane/iam/issues/1018), [#1366](https://github.com/cloud-plane/iam/issues/1366) | [millionsouls/keystone#10](https://github.com/millionsouls/keystone/pull/10) is the demo integration; [cloud-plane/iam#1774](https://github.com/cloud-plane/iam/pull/1774) was in review at the presentation snapshot; [cloud-plane/iam#1646](https://github.com/cloud-plane/iam/pull/1646) and [cloud-plane/iam#1786](https://github.com/cloud-plane/iam/pull/1786) provide Keycloak fixture and live-test coverage |

The endpoint is `POST /v4/oauth2/{domain_id}/token`. For a successful
exchange, Keystone returns an access token for the mapped identity and
authorization scope. The token lifetime is bounded by the assertion expiry
and Keystone's configured lifetime.

### Team contributions and project status

The presentation's upstream status snapshot was **December 7, 2026**: 10 of
12 upstream implementation PRs merged and 2 in review. PR status can change;
the links above are authoritative. [millionsouls/keystone#10](https://github.com/millionsouls/keystone/pull/10)
is demo-branch integration work, not an upstream merge.

| Contributor | Pipeline contributions |
| --- | --- |
| Thinh Nguyen | Issuer verification, claim mapping, algorithm allowlist, replay cache: cloud-plane/iam#1458, cloud-plane/iam#1622, cloud-plane/iam#1639, cloud-plane/iam#1642, cloud-plane/iam#1640 |
| Dominic Murphy | External-token validation profile and end-to-end handler: cloud-plane/iam#1560 and cloud-plane/iam#1774; demo integration: millionsouls/keystone#10; live test: cloud-plane/iam#1786 |
| Zebang Li | RFC 8693 request validation and Keycloak test fixture: cloud-plane/iam#1575 and cloud-plane/iam#1646 |
| Kevin Wang | Token and service-grant lifetime handling: cloud-plane/iam#1459, cloud-plane/iam#1616, cloud-plane/iam#1645 |

For a fine detail overview of each completed task, we recommend reading through the Pull Request descriptions. 

### Unpresented work since Demo-3

1. [Issues cloud-plane/iam#1018](https://github.com/cloud-plane/iam/issues/1018) and [cloud-plane/iam#945](https://github.com/cloud-plane/iam/issues/945) :: [PR cloud-plane/iam#1774](https://github.com/cloud-plane/iam/pull/1774) :: Adds the upstream external-JWT exchange handler. Keystone verifies assertions from configured identity providers, maps verified claims to a Keystone identity and authorization scope, rejects replays, and issues a signed access token whose lifetime cannot exceed the assertion's expiry. Native-token exchange behavior is preserved. In review as of December 8, 2026.

2. [Issue cloud-plane/iam#1366](https://github.com/cloud-plane/iam/issues/1366) :: [PR cloud-plane/iam#1786](https://github.com/cloud-plane/iam/pull/1786) :: Adds live Keycloak-to-Keystone exchange coverage for user and service-account JWTs. The test deploys against real Keycloak and Keystone services, verifies the issued Keystone tokens and their mapped scope, role, and expiry, then confirms replay rejection. This test-only draft is stacked on #1774 and may need retargeting after that dependency merges. The Skaffold `Run tests` step, including the Keycloak exchange target, passed in the December 8 CI run; a later advisory Tempest step reported unrelated failures in credential/OAuth-consumer tests.

3. Several additional PRs presented in Demo-3 have since been revised, iterated, and merged into the upstream.

## 2. Design decisions

1. **Trust the configured issuer, not token-controlled URLs.** The unverified
   `iss` claim is used only to find an enabled, domain-scoped IdP. Verification
   keys are resolved from that IdP's configured JWKS URL or discovery document.
2. **Use stricter rules for external assertions.** An external assertion must
   have the exact Keystone token-endpoint audience, a valid short-lived
   `exp`, and a non-empty `jti`. Missing expiry is not accepted for an external
   JWT; the default expiry work for other token and credential paths does not
   weaken this requirement.
3. **Allowlist algorithms and key types.** An assertion cannot choose an
   arbitrary verification algorithm. The profile's allowed algorithms are
   checked before key selection; RS256 and ES256 are the external profile
   defaults, and HMAC and `none` are rejected. A token signed with HS256 using
   the public key as its secret must not be accepted.
4. **Map before consuming replay capacity.** An assertion that cannot be
   mapped is rejected without occupying cache space. Once mapping succeeds,
   replay state is recorded before identity hydration so a replay cannot create
   or synchronize an identity. For example, an issuer-specific rule can map a
   verified `groups` claim to a Keystone role and project; another issuer's
   rules do not apply to it.
5. **Fail closed on replay-store problems.** The current demo backend is a
   process-local cache and requires explicit opt-in. A replay, unavailable
   store, or full store is never treated as a successful exchange. Full or
   unavailable replay storage returns HTTP 503.
6. **Keep the native path intact.** A native token that decodes but fails
   authorization is not retried as an external assertion. This prevents
   validation fallback from becoming an alternate trust path.
7. **Verify the minted token in the live test.** The Keycloak test obtains
   Keystone's published JWKS and validates the returned token's signature,
   issuer, audience, required claims, mapped name, domain scope, role, and
   expiry.

## 3. Setup
_Exact dependencies, versions, and hardware assumptions. Written so that someone
starting from a clean machine can follow it._

Rust must be installed on the machine. If you use VS Code, see the [official Rust documentation](https://code.visualstudio.com/docs/languages/rust).

1. Install the Rust toolchain using [rustup](https://rustup.rs). The installer supports Windows, macOS, and Linux.
2. The Rust Analyzer extension is available in the VS Code Marketplace.
3. Check that Rust is installed (this workspace requires Rust 1.96 or later):
   ```sh
   rustc --version
   cargo --version
   rustup show
   ```
4. The formatting and lint components can be installed or refreshed with:
   ```sh
   rustup component add rustfmt clippy
   ```
5. Clone the OpenStack Keystone fork (our testing fork). Our code is on the `demo-3` branch, so clone that branch:
   ```sh
   git clone -b final-demo https://github.com/millionsouls/keystone.git
   cd keystone
   git branch --show-current
   ```
6. The last command should print `final-demo`.
7. Keystone needs `protoc` to build. On macOS, run `brew install protobuf`. On Ubuntu, run:
   ```sh
   sudo apt-get install protobuf-compiler pkg-config libssl-dev
   ```

## 4. Running the experiments
Run every command inside the fork clone from Setup (`millionsouls/keystone`, branch `final-demo`), not in this repo.

The commands, exact expected outcomes, and live-run record are in the
[experiment plan](../experiment/artifact-experiment.md). It distinguishes
unit tests, the in-process router integration test, broad regression suites;
passing one is not presented as evidence for another.

### Deployed Keycloak-to-Keystone test

One test we report is the **Functional and interoperability testing** GitHub Actions workflow. 
It provisions an ephemeral K3s cluster, builds and deploys Keystone and its dependencies (including
Keycloak), then runs the Skaffold verification targets. No developer-managed
Keycloak credentials or existing cloud are required for that workflow. This demos our end-to-end 
full system live run. 

To run this test, we use the GitHub workflow in [functional.yml](https://github.com/cloud-plane/iam/blob/main/.github/workflows/functional.yml)
which is the reference for cluster provisioning and build/deploy order. This GitHub actions runs
automatically at the time of Pull Request. We were advised to rely on this testing method over
attempting a local deployment of keycloak and the relevant keystone build. While recreating these tests
locally is not feasable, the workflow results in the sponsor repository are public and can be found
at the link here: [Functional/Interoperability Testing](https://github.com/cloud-plane/iam/actions/runs/48119156978)

## 5. Claims and Limitations
### Results reported for the final demo

- **55/55 focused demonstration tests passing**
- >**4,731 lines added**
  across merged PRs (including tests and docs) and **1,435 core unit tests
  passing**.
- The default integration suite passed **350 tests** with 156 skipped.
- The full Raft integration suite passed **500 tests** with 6 skipped.
- The focused OAuth2-token-exchange/service-grant Raft selection passed
  **15 tests**.
- The deployed Keycloak test completed through the `github-ci` Skaffold
  verification profile. On commit `eb0f477e`, the Actions job's `Run tests`
  step, which invokes `skaffold verify` and includes the
  `test-token-exchange-keycloak` target, passed. See the [CI job](https://github.com/cloud-plane/iam/actions/runs/47964349147/job/147134565155).
- That same K3s job later reported five failures in its advisory Tempest
  identity-compatibility step (credential/OAuth-consumer endpoints). That
  step is configured `continue-on-error`; these failures are distinct from
  the successful Skaffold `Run tests` step and do not establish an OAuth2
  exchange failure.

The exact commands, test scope, expected assertions, and rerun instructions
are recorded in the experiment document. Counts may change as upstream tests
are added.

### Limitations

- Assertion replay protection in this demo is **node-local** and lost on
  restart. It is not a guarantee against replay across Keystone nodes or
  process restarts. The live test uses same-replica affinity to test the
  current single-node behavior.
- Enabling per-node replay protection requires explicit opt-in. The test
  configuration enables it only for the test deployment.
- The exchange path uses configured JWKS/discovery; IdPs configured only
  with `jwt_validation_pubkeys` are not covered by this path.
- Mapping rules must resolve to a supported authorization scope. A trusted
  issuer alone does not grant access.
- The separate service-grant expiry PR (cloud-plane/iam#1645) is not part of
  the external JWT exchange itself.
- The live test creates temporary Keycloak realms and Keystone domains and
  cleans them up on normal completion. An interrupted test may require
  cleanup by the operator.

### Functionality Tests Contributed to the Test Suites
#### Verification tests (#1639)
- `external_profile_defaults_to_rs256_and_es256`
- `external_profile_accepts_configured_ps256`
- `external_profile_accepts_configured_eddsa`
- `external_profile_rejects_algorithm_outside_configured_list`
- `external_profile_rejects_hs256_token`
- `external_profile_rejects_alg_none_token`
- `profile_never_allows_hmac_or_an_empty_list` (renamed in #1642)

#### Verification tests (#1642)
- `profile_allows_only_public_key_algorithms_and_not_an_empty_list`
- `external_profile_rejects_es256_token_against_an_rsa_only_jwks`
- `external_profile_rejects_rs256_token_against_an_ec_only_jwks`

#### Replay-cache tests (#1640)
- `test_replay_rejected_and_other_id_or_scope_accepted`
- `test_entry_dies_exactly_at_expires`
- `test_scope_quota_does_not_evict`
- `test_fresh_scope_flood_sheds_load_and_keeps_live_entries`
- `test_expired_entries_free_room`
- `test_reusing_expired_id_does_not_inflate_count`
- `test_overwrite_allowed_at_quota`
- `test_purge_expired`

#### Assertion replay-cache tests (#1640)
- `test_second_use_of_a_jti_is_refused`
- `test_same_jti_is_independent_per_domain_and_issuer`
- `test_scope_is_injective`
- `test_entry_lives_until_exp_plus_skew`
- `test_one_issuer_cannot_fill_the_cache`
- `test_purge_expired`

#### Token exchange handler tests — PR #1575 (merged)

- `test_token_exchange_accepts_access_token_subject_type` — checks that an existing `access_token` request still works.
- `test_token_exchange_accepts_keystone_subject_type` — checks that the Keystone-specific token type is accepted.
- `test_token_exchange_missing_subject_token_type_is_invalid_request` — checks that omitting the type returns `invalid_request`.
- `test_token_exchange_empty_subject_token_type_is_invalid_request` — checks that `subject_token_type=` returns `invalid_request`.
- `test_token_exchange_unsupported_subject_token_type_is_invalid_request` — checks that an unknown type returns `invalid_request`.
- `test_token_exchange_rate_limit_precedes_subject_token_type_validation` — checks that rate limiting runs before type validation.
- `test_token_exchange_rejects_actor_token`, `test_token_exchange_rejects_actor_token_type`, and `test_token_exchange_rejects_resource_even_if_empty_or_repeated` — check that unsupported parameters are rejected.
- `test_token_exchange_rejects_unsupported_scope_without_issuing_token` — checks that an unsupported scope does not result in a new token.

#### Token exchange API tests — PR #1575 (merged)

- `test_token_exchange_success_with_jwt_type` and `test_token_exchange_success_with_keystone_type` — cover successful exchange through the existing Keystone validation path.
- `test_token_exchange_requires_subject_token_type` and `test_token_exchange_rejects_unsupported_subject_token_type` — check that the HTTP API rejects missing and unsupported types.
- `test_token_exchange_rejects_unsupported_rfc8693_parameters` — checks rejection of unsupported request parameters at the API level.
- `test_token_exchange_accepts_requested_output_type_and_scope` — checks that a valid request succeeds and the response reports the issued token type and scope.

#### External JWT exchange tests — millionsouls/keystone#10

- `issuer_extraction_only_selects_a_candidate` — checks that issuer extraction selects a candidate provider rather than establishing trust.
- `production_handler_fails_closed_before_mapping_without_replay_cache` — checks that unavailable replay protection blocks exchange before mapping.
- `external_exchange_verifies_maps_mints_claims_and_rejects_replay` — exercises external dispatch, verification, mapping, issued claims and expiry, then rejects reuse of the assertion.
- `external_exchange_rejects_untrusted_issuer_before_mapping` — rejects an issuer without a trusted provider.
- `external_exchange_rejects_bad_signatures_audiences_and_expired_tokens` — rejects invalid signatures, incorrect audiences, and expired assertions.
- `unmatched_mapping_does_not_consume_replay_capacity` — verifies that missing mappings neither hydrate identities nor consume replay-cache entries.
- `replay_cache_quota_errors_fail_closed` — checks that replay-capacity errors produce HTTP 503 rather than allowing exchange.
- `identity_provider_discovery_resolves_jwks` — checks JWKS resolution through a local OIDC discovery fixture.
- `external_token_expiry_never_exceeds_assertion_expiry` — checks both expiry ceilings and rejection when no positive lifetime remains.

These tests cover the demo integration. They do not constitute a live external identity provider system test.

#### Keycloak JWT fixture — PR #1646 (merged)

- `keycloak_issues_user_and_service_account_subjects` — prepares a user JWT and a service account JWT from Keycloak. It checks that both tokens name Keystone’s exact token endpoint as their audience and have distinct subject and token IDs.
- The fixture covers JWT issuancew and claim checks.
