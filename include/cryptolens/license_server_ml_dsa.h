#pragma once

#include "error.h"

#ifdef __cplusplus
extern "C" {
#endif

#ifdef CRYPTOLENS_ENABLE_ML_DSA
/* Return the verified license as JSON, owned by the caller and freed with
 * cryptolens_free_ml_dsa_claims. Validate machine, expiry and lease rules before use. */
char *cryptolens_verify_local_ml_dsa_license(const char *response_json,
    const char *trusted_public_key_pem, int product_id, const char *license_key);
/* Read a hosted .skm file and verify it with the trusted publisher key. */
char *cryptolens_verify_ml_dsa_activation_file(const char *path,
    const char *trusted_publisher_key_pem, int product_id, const char *license_key);
void cryptolens_free_ml_dsa_claims(char *claims);

typedef struct cryptolens_ml_dsa_approval cryptolens_ml_dsa_approval;
/* Keep the approval until completion, then destroy it. Its URL is borrowed. */
cryptolens_ml_dsa_approval *cryptolens_begin_ml_dsa_delegated_login(
    const char *parent_token, const char *machine_code, const char *app_name, int expires);
const char *cryptolens_ml_dsa_approval_url(const cryptolens_ml_dsa_approval *approval);
void cryptolens_destroy_ml_dsa_approval(cryptolens_ml_dsa_approval *approval);
/* Returns 1 with a token, 0 while pending, or -1 on failure. Free the token with cryptolens_free_ml_dsa_claims. */
int cryptolens_complete_ml_dsa_delegated_login(cryptolens_error_t *error,
    cryptolens_ml_dsa_approval *approval, char **token);
char *cryptolens_get_ml_dsa_delegated_licenses(cryptolens_error_t *error, const char *token,
    const char *publisher_pem, const char *machine_code);
char *cryptolens_verify_ml_dsa_delegated_licenses(const char *response_json,
    const char *publisher_pem, const char *machine_code);

/* Return verified hosted license claims as JSON. Free with cryptolens_free_ml_dsa_claims. */
char *cryptolens_activate_hosted_ml_dsa_license(cryptolens_error_t *error, const char *token,
    const char *trusted_publisher_key_pem, int product_id, const char *license_key, const char *machine_code);
char *cryptolens_get_hosted_ml_dsa_license(cryptolens_error_t *error, const char *token,
    const char *trusted_publisher_key_pem, int product_id, const char *license_key);
#endif

#ifdef __cplusplus
}
#endif
