#pragma once

#include <stddef.h>
#include <stdint.h>
#include "request_handler.h"

#ifdef __cplusplus
extern "C" {
#endif

#ifdef CRYPTOLENS_ENABLE_ML_KEM
typedef struct cryptolens_offline_usage_entry {
  int64_t data_object_id;
  int32_t increment;
} cryptolens_offline_usage_entry_t;

/* Returns a prepared Base64 envelope, or NULL on failure. Release it with free(). */
char *cryptolens_create_ml_kem_usage_upload(
    const char *public_key_pem, int32_t product_id, const char *license_key,
    const char *batch_id, const cryptolens_offline_usage_entry_t *entries, size_t count);

/* Returns the API response body. Release it with free(). */
char *cryptolens_submit_ml_kem_usage_upload(
    cryptolens_error_t *error, cryptolens_RH_t *handler, const char *token,
    int32_t product_id, const char *license_key, const char *data);
#endif

#ifdef __cplusplus
}
#endif
