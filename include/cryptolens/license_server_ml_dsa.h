#pragma once

#ifdef __cplusplus
extern "C" {
#endif

#ifdef CRYPTOLENS_ENABLE_ML_DSA
/* Return the verified license as JSON, owned by the caller and freed with
 * cryptolens_free_ml_dsa_claims. Validate machine, expiry and lease rules before use. */
char *cryptolens_verify_local_ml_dsa_license(const char *response_json,
    const char *trusted_public_key_pem, int product_id, const char *license_key);
void cryptolens_free_ml_dsa_claims(char *claims);
#endif

#ifdef __cplusplus
}
#endif
