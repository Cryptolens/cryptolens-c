#pragma once

#include "error.h"

#ifdef __cplusplus
extern "C" {
#endif

#ifdef CRYPTOLENS_ENABLE_ML_DSA
/* Hosted API. Pass the RSA XML/PEM or ML-DSA-44 Base64/PEM public key.
 * Returns verified license JSON, or NULL on failure. Free with cryptolens_free_claims.
 * Apply your application's machine, lease and expiry rules to the returned license. */
char *cryptolens_key_activate(cryptolens_error_t *error, const char *token,
    const char *public_key, int product_id, const char *license_key, const char *machine_code);
char *cryptolens_key_get(cryptolens_error_t *error, const char *token,
    const char *public_key, int product_id, const char *license_key);
void cryptolens_free_claims(char *claims);

/* Return the verified license as JSON, owned by the caller and freed with
 * cryptolens_free_ml_dsa_claims. Validate machine, expiry and lease rules before use. */
char *cryptolens_verify_local_ml_dsa_license(const char *response_json,
    const char *trusted_public_key_pem, int product_id, const char *license_key);
/* Read a hosted .skm file and verify it with the trusted publisher key. */
char *cryptolens_verify_ml_dsa_activation_file(const char *path,
    const char *trusted_publisher_key_pem, int product_id, const char *license_key);
void cryptolens_free_ml_dsa_claims(char *claims);

typedef enum {
  CRYPTOLENS_LICENSE_RSA = 0,
  CRYPTOLENS_LICENSE_ML_DSA_44 = 1,
  CRYPTOLENS_LICENSE_AUTO = 2
} cryptolens_license_signature_t;

typedef struct {
  const char *public_key;
  const char *server_url; /* NULL selects the hosted API. */
  cryptolens_license_signature_t signature_algorithm;
} cryptolens_license_options_t;

/* Returns verified claims JSON. Free it with cryptolens_free_claims. */
char *cryptolens_activate_configured(cryptolens_error_t *error, const cryptolens_license_options_t *options,
    const char *token, int product_id, const char *license_key, const char *machine_code, int floating_time_interval);
char *cryptolens_get_key_configured(cryptolens_error_t *error, const cryptolens_license_options_t *options,
    const char *token, int product_id, const char *license_key);

char *cryptolens_activate_hosted_ml_dsa_license(cryptolens_error_t *error, const char *token,
    const char *trusted_publisher_key_pem, int product_id, const char *license_key, const char *machine_code);
char *cryptolens_get_hosted_ml_dsa_license(cryptolens_error_t *error, const char *token,
    const char *trusted_publisher_key_pem, int product_id, const char *license_key);
#endif

#ifdef __cplusplus
}
#endif
