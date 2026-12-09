# Artifact Documentation

*Due in the `final-demo` branch*

**The TA will run this document.** If they cannot follow it, you lose points.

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

| Stage | Check and security property | Work |
| --- | --- | --- |
| 1. Request | Apply the per-client rate limit first; validate required RFC 8693 parameters and supported token types; return `issued_token_type` on success. | [cloud-plane/iam#1575](https://github.com/cloud-plane/iam/pull/1575), merged |
| 2. Issuer | Select an enabled IdP configured for the requested domain before any key fetch. Keys come from that IdP's JWKS URL or OIDC discovery, never from a URL supplied by the token. | [cloud-plane/iam#1458](https://github.com/cloud-plane/iam/pull/1458), merged |
| 3. Token profile | Require the external profile's exact Keystone token-endpoint audience, short maximum lifetime, and `jti`; preserve native-token validation rules. | [cloud-plane/iam#1560](https://github.com/cloud-plane/iam/pull/1560), merged |
| 4. Algorithm | Check the JWT algorithm against an explicit public-key allowlist before looking up a key. External profiles allow RS256 and ES256 by default; reject `none`, HMAC, and key/algorithm type mismatches. | [cloud-plane/iam#1639](https://github.com/cloud-plane/iam/pull/1639) and [cloud-plane/iam#1642](https://github.com/cloud-plane/iam/pull/1642), merged |
| 5. Mapping | Apply the issuer-bound token-exchange mapping to verified claims. The mapping determines the Keystone identity and authorization; no matching rule means rejection. | [cloud-plane/iam#1622](https://github.com/cloud-plane/iam/pull/1622), merged |
| 6. Replay | Record `(domain, issuer, jti)` through assertion `exp` plus 60 seconds and reject a second use. Keep live entries when capacity is exhausted and fail with HTTP 503 rather than evicting one. | [cloud-plane/iam#1640](https://github.com/cloud-plane/iam/pull/1640), merged |
| 7. Expiry | A newly issued token cannot outlive its input. General tokens without expiry receive a 15-minute default; service-grant expiry follows grant expiry, client maximum lifetime, then access-token lifetime. External JWTs still require their own `exp`. | [cloud-plane/iam#1459](https://github.com/cloud-plane/iam/pull/1459), [cloud-plane/iam#1616](https://github.com/cloud-plane/iam/pull/1616), and [cloud-plane/iam#1645](https://github.com/cloud-plane/iam/pull/1645); cloud-plane/iam#1645 was in review at the presentation snapshot |
| 8. Orchestration | Keep native-token handling unchanged; only attempt external validation when the native validator cannot decode the subject token. Verify, map, record replay state, hydrate identity, then issue a scoped, signed token with a fresh `jti`. | [millionsouls/keystone#10](https://github.com/millionsouls/keystone/pull/10) is the demo integration; [cloud-plane/iam#1774](https://github.com/cloud-plane/iam/pull/1774) was in review at the presentation snapshot |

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

### [1] Allowed signing algorithms
| Item | Details |
| --- | --- |
| Supports | Algorithms not on the allowlist, HMAC, `alg: none`, and wrong key types are rejected (PRs #1639 and #1642). |
| Command | See `experiments/README.md`. |
| Expected runtime | 5 to 10 minutes on the first run (for compilation), then about 10 seconds. |
| Expected output | `9 passed; 0 failed` |

### [2] Replay cache
| Item | Details |
| --- | --- |
| Supports | The same `jti` is refused the second time, a full cache keeps live entries, and the DPoP cache works as before (PR #1640). |
| Command | See `experiments/README.md`. |
| Expected runtime | A few seconds, the build is already done by experiment [1]. |
| Expected output | `23 passed; 0 failed` (8 general cache, 6 assertion cache, 9 DPoP cache) |

### [3] Token Default Expiry
| Item | Details |
| --- | --- |
| Supports | A presented token with no expiry has a default expiration of 15 minutes applied. |
| Command | See `experiments/README.md`. |
| Expected runtime | A few minutes for the first compile; seconds afterward. |
| Expected output | All tests should pass with no failures. Ignored tests are expected and are not relevant. |

### [4] Service Chain Expiration
| Item | Details |
| --- | --- |
| Supports | Service delegation chain for service grants should have an expiration, and generated tokens should have an expiry. |
| Command | See `experiments/README.md`. |
| Expected runtime | A few minutes for the first compile; seconds afterward. |
| Expected output | All tests should pass with no failures. Ignored tests are expected and are not relevant. |
### [5] RFC 8693 token exchange validation

| Item | Details |
| --- | --- |
| Supports | Verifies that existing `access_token` requests still work, missing, empty, or unsupported `subject_token_type` values return `invalid_request`, and successful exchanges include `issued_token_type` (PR #1575). |
| Command | See `experiments/README.md`. |
| Expected runtime | The first run may take several minutes to compile. |
| Expected output | All matching tests pass with `0 failed`. |

### [6] Keycloak JWT Fixture

Run this command on a checkout that  PR #1646.

| Item | Details |
| --- | --- |
| Supports | The fixture obtains a user JWT and a service account JWT from Keycloak and checks audience of each JWT matches the exact OAuth2 token endpoint URL. | |
| Command | `cargo test --locked -p test_federation --test keycloak_token_exchange --no-run` |
| Expected runtime | Depends on the build cache. |
| Expected output | Cargo builds the `keycloak_token_exchange` test executable. |
| Current status | Passed test and merged to upstream |

### [7] External JWT exchange

| Item | Details |
| --- | --- |
| Supports | External assertion verification, identity mapping, issued-token claims and lifetime, replay rejection, fail-closed behavior, and replay configuration validation. |
| Instructions | Follow **External JWT Exchange** in [the experiments README](../experiments/README.md#external-jwt-exchange--millionsoulskeystone10). |
| Where to run | The root of the `millionsouls/keystone` fork checkout, branch `demo-3`. |
| Dependencies | Rust and the system build dependencies from Section 3. No running Keystone or Keycloak is required. |
| Expected runtime | Several minutes for an initial build; cached runs are substantially faster. |
| Expected output | All selected tests pass with `0 failed`. Verified on commit `7aab548f`: 8 handler tests, 1 token-lifetime test, and 1 configuration-validation test passed. |
| Limitations | Uses mocked providers and local HTTP fixtures. |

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
### [1] Allowed Algorithms
**Claims**
- A token whose `alg` is not on the profile's list is rejected before any key is looked up.
- HS256/384/512 and `alg: none` are always rejected. A profile that lists one, or lists nothing, is invalid.
- External profiles allow RS256 and ES256 by default, and a configured list (PS256, EdDSA) also works.
- Keystone-native profiles allow only the configured algorithm.
- A key of the wrong type for the algorithm is rejected.
- A bad list gives `InvalidAlgorithmList`, and `InvalidProfile` is only for missing issuers or audiences.

**Limitations**
- The list is set in code, not per identity provider.
- Only `verify_subject_token_jwt` is covered. The federation login code (`verify_jwt`) is not changed.
- `verify_external_jwt` doesn't use these profiles yet. That is the next part of issue #1636.
- The wrong-key-type tests only check what the crypto library already does.
- #1639 is merged. #1642 is in review and could change.

### [2] Replay Cache
__Claims__
- A second use of the same `jti` from the same domain and issuer is refused while the entry is live.
- The same `jti` from another domain or issuer is not affected.
- An entry stays until `exp` plus 60 seconds, then the `jti` is accepted again.
- A full cache refuses new tokens and keeps live entries.
- One issuer can't use up the space of the others.
- The DPoP cache works as before.

__Limitations__
- Nothing calls the cache yet. The token endpoint still has to use it.
- It is in memory in one process, so each node has its own cache and a restart empties it. External tokens live at most 5 minutes, so the gap is small.
- Size limits are set in code, not read from the config.
- The maintainer added a `SingleUseStore` trait (#1641) after #1640 was opened. The cache should implement it, so #1640 will be reworked.
- A token without a `jti` can't be checked. Whether to reject those is not decided yet.
- #1640 is in review and could change.

### [3] RFC 8693 Token Exchange Validation
**Claims**

- Keystone requires `subject_token_type`. A missing, empty, or unsupported value returns HTTP 400 with `invalid_request`.
- Both exchange flows apply the per-client rate limit before checking the exchange parameters.
- Unsupported resources return `invalid_target`, and unsupported scopes return `invalid_scope`.
- A successful exchange includes `issued_token_type`, so the client knows it received an access token.

**Limitations**

- Declaring `jwt` does not allow tokens from external identity providers. 
- The endpoint supports only the `openstack:api` scope for token exchange. Actor tokens and the `resource` parameter are not supported.
- Clients that previously omitted `subject_token_type` must now send it.
- PR #1575 was merged upstream.

### [4]  Keycloak JWT Fixture

**Claims**

- The fixture is designed to get two JWTs from Keycloak: one for a user and one for a client account.
- It checks that both tokens name Keystone’s exact `/token` URL as their only audience. It also checks the issuer, usernames, distinct subject and token IDs, and short lifetimes.
- The test target compiled. A separate run confirmed that an unreachable Keystone makes the test fail instead of skipping.

**Limitations**

- The live run with Keycloak in k3s is still pending, so successful JWT issuance in that environment has not been verified.
- The fixture does not submit the JWTs for exchange or check the resulting identities and roles.

### [5] External JWT Exchange

**Claims**

- The demo connects external JWT verification, identity mapping, replay protection, and access-token issuance.
- Native JWT subjects retain the native validation path. Native authorization failures do not fall through to external verification.
- Identity providers are selected by issuer within the requested domain before fetching verification keys.
- Mapping evaluation precedes replay insertion; replay insertion precedes identity hydration.
- Issued tokens contain mapped identity information and effective roles, and cannot outlive the external assertion.
- External assertions require a valid expiry and non-empty `jti`.
- Focused tests cover successful exchange and rejection paths, including replay and unavailable replay protection.

**Limitations**

- The replay implementation is a cherry-picked development snapshot, not a finalized upstream dependency.
- External exchange requires explicit opt-in to process-local replay protection. Protection is neither shared across nodes nor retained across restarts.
- Identity providers configured only with `jwt_validation_pubkeys` are not supported by this exchange path; JWKS or discovery configuration is required.
- The exchange handler's external-assertion profile uses its configured defaults; this change does not add per-identity-provider algorithm configuration.
- The handler tests use mocked providers and local HTTP fixtures. The external-exchange success test inspects the minted token's claims but does not independently verify its signature.
- The Keycloak fixture remains separate: obtaining JWTs does not demonstrate their successful exchange or downstream API acceptance.

### [6] Service Grants and Token Expiration
Service grants and issued tokens should all have an expiration time. Service-grant expiration should first use any user-applied expiration, then any preconfigured `max_access_lifetime` set by the client, and finally the default lifetime stated in `Config.oauth2` in `lib.rs`.

All OAuth 2.0 tokens, subject tokens, and application credentials require an `expire_at` field. If none is provided, a default of 15 minutes is applied. Whether configured or defaulted, the lifetime must be in the future so that the token does not expire immediately upon issuance. If more than one valid lifetime is available, the shortest one is used.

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
