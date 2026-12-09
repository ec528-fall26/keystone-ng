# Final Demo Experiment Plan

## 1. Reproduction baseline

Install system build dependencies as described in
[artifact documentation](../docs/artifact-documentation.md#3-setup).

## 2. Focused security and behavior tests

These commands exercise the individual checks without needing a running
Keycloak service.

### External signing-algorithm profile

```sh
cargo test -p openstack-keystone-core --lib external_profile
cargo test -p openstack-keystone-core --lib \
  profile_allows_only_public_key_algorithms_and_not_an_empty_list
```

**Checks:** default external algorithms, configured allowlists, rejection
before key lookup for disallowed algorithms, HMAC/`none` rejection, invalid
algorithm lists, and wrong-key-type signatures.

**Expected result:** 9 passed, 0 failed on the recorded demo-3 implementation
snapshot. 

### Replay cache

```sh
cargo test -p openstack-keystone-core --lib replay
```

**Checks:** duplicate `(domain, issuer, jti)` rejection; isolation across
domains and issuers; retention through expiry plus clock skew; no eviction of
live entries when full; issuer capacity bounds; and unchanged DPoP replay
behavior.

**Expected result:** all selected replay tests pass. 23 tests (8 general replay-cache, 6 assertion-cache, and 9 DPoP).

Our local `SingleUseStore` implementation on [#1774](https://github.com/cloud-plane/iam/pull/1774) also runs the shared conformance
suite:

```sh
cargo test -p openstack-keystone-core --lib single_use::local::tests
```

This includes `suite_passes_for_local_store` and
`suite_passes_with_domain_bound`. The final-demo branch does not include this implementation
as it is actively under review and likely to change. Do not run the additional single_use tests,
they are not included in the final result claims. 

### RFC 8693 request validation

```sh
cargo test -p openstack-keystone --lib token_exchange
```

**Checks:** existing supported token requests, missing/empty/unsupported
`subject_token_type`, invalid request parameters, and `issued_token_type` on
success.

**Expected result:** all matching tests pass with 0 failures.

### External exchange handler, expiry, and configuration

```sh
cargo test -p openstack-keystone external_assertion::tests
cargo test -p openstack-keystone-core --lib oauth2_client::token_exchange::tests
cargo test -p openstack-keystone-core --lib \
  external_token_expiry_never_exceeds_assertion_expiry
cargo test -p openstack-keystone --lib api::v4::oauth2::token::token_exchange
cargo test -p openstack-keystone-config assertion_replay
```

**Checks:** trusted versus untrusted issuer, JWKS/discovery and signature
validation, audience/expiry rejection, mapping, token claims, replay,
fail-closed replay-store errors, assertion-expiry caps, and replay-cache
configuration bounds. The token-exchange module selector also covers the
native-token fallback boundary and handler expiry checks.

**Expected result:** every selected test passes with 0 failures. Counts depend
on the revision; use the test-runner totals from the pinned commit.

### Additional PR-contributed unit suites

These selectors cover the earlier implementation PRs and are included so the
functionality inventory in the artifact document is reproducible.
Test names explicitly marked historical in that inventory were superseded or
consolidated before the pinned final-demo snapshot; the commands here exercise
the surviving tests and current equivalents, not those obsolete test names.

#### Issuer/JWKS verification and subject-token profiles (#1458, #1560)

```sh
cargo test -p openstack-keystone --lib federation::api::oidc_utils::tests
cargo test -p openstack-keystone-core --lib oauth2_client::verify::tests
```

The first command covers unverified issuer extraction, trusted-issuer
selection, configured JWKS/discovery, signature validation, issuer and
audience checks, and invalid-token rejection. The second covers native and
external subject-token profiles, JWT-SVID claim requirements, issuer
allowlists, exact audience, and maximum lifetime/age.

#### Mapping-source serialization and issuer-specific keys (#1622)

```sh
cargo test -p openstack-keystone-core-types --lib test_token_exchange
cargo test -p openstack-keystone-api-types --lib \
  test_token_exchange_source_round_trips_through_core
```

The core-types tests cover token-exchange source encoding, injectivity,
issuer separation, separator/prefix ambiguity, and serialization shape. The
API-types test covers round-tripping the source through the core model.

#### Service-grant lifetime rules (#1645)

```sh
cargo test -p openstack-keystone-core --lib service_grant
cargo nextest run -p test_integration --profile raft \
  -E 'test(/test_token_exchange_caps_expiry_at_short_lived_app_credential/)'
```

This selection exercises grant creation and redemption lifetime caps,
deployment backstops, explicit expiry, and current client maximum-grant
lifetime behavior.

#### Supporting external-exchange tests (#10, #1774)

```sh
cargo test -p openstack-keystone-core --lib mapping::service::tests
cargo test -p openstack-keystone-core --lib oauth2_metrics::tests
cargo test -p cadf assertion_replay_context_is_signed_and_round_trips
```

These cover rejecting a changed mapping ruleset before identity hydration,
bounded replay-metric labels and store-error labeling, and signed replay
context round-tripping. The handler/discovery selectors above cover the
remaining focused external-exchange tests; the next section runs the separate
router-level end-to-end test.

## 3. In-process end-to-end exchange

Run the router-level test with real test providers and a local JWKS fixture:

```sh
cargo nextest run -p test_integration --profile raft \
  -E 'test(/test_external_jwt_exchange_with_real_providers/)'
```

This sends an external JWT through Keystone's real `/v4/oauth2/{domain}/token`
router, but its IdP and JWKS are test providers rather than a deployed
Keycloak service. It verifies successful mapping and token issuance,
issuer isolation, token scope/roles and expiry, replay rejection, and
fail-closed behavior.

**Expected result:** 1 passed, 0 failed. This result is an in-process
integration test demonstrating the final success set for end to end 
token exchange set in our original design proposal.

## 4. Broad regression suites

These suites check that the pipeline work did not regress the surrounding
integration behavior. They are useful additional evidence, but do not replace
the dedicated live Keycloak test.

### Default integration suite

```sh
cargo nextest run -p test_integration --test-threads 1
```

**Recorded result:** 350 passed; 156 skipped by the default profile.

### Full Raft integration suite

```sh
cargo nextest run -p test_integration --profile raft --test-threads 1
```

**Recorded result:** 500 passed; 6 skipped by the Raft profile.

### OAuth2 exchange and service-grant selection

```sh
cargo nextest run -p test_integration --profile raft --test-threads 1 \
  -E 'test(/oauth2_token_exchange/) | test(/service_grant/)'
```

**Recorded result:** 15 passed; 491 filtered out.

## 5. Interpretation and limitations

- The router-level test uses local test providers; only the live test exercises
  Keycloak-issued user and service-account JWTs against a deployed Keystone.
- External assertions must include `exp` and `jti`, and their audience must
  exactly match the Keystone token endpoint advertised by discovery.
- A trusted issuer does not bypass mapping or authorization. Unmapped
  assertions are rejected.
- `#1645` service-grant expiry work is a separate token-lifetime contribution,
  not part of the live external-JWT exchange.
