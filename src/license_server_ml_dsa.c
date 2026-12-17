#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <openssl/bn.h>
#include <openssl/core_names.h>
#include <openssl/evp.h>
#include <openssl/param_build.h>
#include <openssl/params.h>
#include <openssl/pem.h>

#include "cJSON.h"
#include "server_error.h"
#include "cryptolens/internal/decode_base64.h"
#include "cryptolens/license_server_ml_dsa.h"
#define CRYPTOLENS_COMPILING
#include "cryptolens/request_handler.h"
#include "cryptolens/machine_code_computer.h"

static int public_key_id(EVP_PKEY *key, char output[65])
{
  static const char hex[] = "0123456789abcdef";
  unsigned char digest[32];
  unsigned int digest_size = 0;
  unsigned char *der = NULL;
  int der_size = i2d_PUBKEY(key, &der);
  unsigned int i;
  int ok = der_size > 0 && EVP_Digest(der, (size_t)der_size, digest, &digest_size, EVP_sha256(), NULL) == 1
      && digest_size == sizeof(digest);
  OPENSSL_free(der);
  if (!ok) { return 0; }
  for (i = 0; i < digest_size; ++i) {
    output[2 * i] = hex[digest[i] >> 4];
    output[2 * i + 1] = hex[digest[i] & 15];
  }
  output[64] = '\0';
  return 1;
}

static int string_matches(const cJSON *object, const char *name, const char *expected)
{
  const cJSON *value = cJSON_GetObjectItemCaseSensitive(object, name);
  return cJSON_IsString(value) && value->valuestring && strcmp(value->valuestring, expected) == 0;
}

static unsigned char ascii_upper(unsigned char ch)
{
  return ch >= 'a' && ch <= 'z' ? (unsigned char)(ch - 'a' + 'A') : ch;
}

static int license_key_matches(const cJSON *field, const char *expected)
{
  if (!cJSON_IsString(field) || !field->valuestring) { return 0; }

  const char *actual = field->valuestring;
  while (*actual && *expected) {
    if (ascii_upper(*actual++) != ascii_upper(*expected++)) { return 0; }
  }
  return *actual == *expected;
}

/* QuickStart exports the two RSA public parameters in .NET RSAKeyValue order.
 * Accept just that format. There is no need to evaluate general XML. */
static const char *skip_space(const char *text)
{
  return text + strspn(text, " \t\r\n");
}

static BIGNUM *read_rsa_number(const char **cursor, const char *open, const char *close)
{
  const char *start = skip_space(*cursor);
  if (strncmp(start, open, strlen(open)) != 0) { return NULL; }
  start += strlen(open);

  const char *end = strchr(start, '<');
  if (!end || end == start || end - start > 4096 || strncmp(end, close, strlen(close)) != 0) {
    return NULL;
  }

  char value[4097];
  size_t length = (size_t)(end - start);
  memcpy(value, start, length);
  value[length] = '\0';

  cryptolens_error_t error = {0};
  unsigned char *decoded = NULL;
  size_t size = 0;
  cryptolens_IN_decode_base64(&error, value, &decoded, &size);
  BIGNUM *number = decoded && size ? BN_bin2bn(decoded, (int)size, NULL) : NULL;
  free(decoded);
  *cursor = end + strlen(close);
  return number;
}

static EVP_PKEY *read_rsa_xml(const char *cursor)
{
  EVP_PKEY *key = NULL;
  EVP_PKEY_CTX *context = NULL;
  OSSL_PARAM_BLD *builder = NULL;
  OSSL_PARAM *params = NULL;
  BIGNUM *n = read_rsa_number(&cursor, "<Modulus>", "</Modulus>");
  BIGNUM *e = read_rsa_number(&cursor, "<Exponent>", "</Exponent>");
  cursor = skip_space(cursor);
  const char end_tag[] = "</RSAKeyValue>";
  if (!n || !e || strncmp(cursor, end_tag, sizeof(end_tag) - 1) != 0
      || *skip_space(cursor + sizeof(end_tag) - 1)) {
    goto cleanup;
  }

  builder = OSSL_PARAM_BLD_new();
  if (!builder || !OSSL_PARAM_BLD_push_BN(builder, OSSL_PKEY_PARAM_RSA_N, n)
      || !OSSL_PARAM_BLD_push_BN(builder, OSSL_PKEY_PARAM_RSA_E, e)) { goto cleanup; }

  params = OSSL_PARAM_BLD_to_param(builder);
  context = EVP_PKEY_CTX_new_from_name(NULL, "RSA", NULL);
  if (!params || !context || EVP_PKEY_fromdata_init(context) <= 0
      || EVP_PKEY_fromdata(context, &key, EVP_PKEY_PUBLIC_KEY, params) <= 0) {
    EVP_PKEY_free(key);
    key = NULL;
    goto cleanup;
  }

  EVP_PKEY_CTX_free(context);
  context = EVP_PKEY_CTX_new_from_pkey(NULL, key, NULL);
  if (!context || EVP_PKEY_public_check(context) != 1) {
    EVP_PKEY_free(key);
    key = NULL;
  }

cleanup:
  EVP_PKEY_CTX_free(context);
  OSSL_PARAM_free(params);
  OSSL_PARAM_BLD_free(builder);
  BN_free(n);
  BN_free(e);
  return key;
}

static EVP_PKEY *read_signing_key(const char *text)
{
  if (!text || strlen(text) > INT_MAX) { return NULL; }
  text = skip_space(text);
  const char rsa_tag[] = "<RSAKeyValue>";
  if (strncmp(text, rsa_tag, sizeof(rsa_tag) - 1) == 0) {
    return read_rsa_xml(text + sizeof(rsa_tag) - 1);
  }
  if (strncmp(text, "-----BEGIN ", 11) == 0) {
    BIO *bio = BIO_new_mem_buf(text, (int)strlen(text));
    if (!bio) { return NULL; }
    EVP_PKEY *key = PEM_read_bio_PUBKEY(bio, NULL, NULL, NULL);
    BIO_free(bio);
    return key;
  }

  cryptolens_error_t error = {0};
  unsigned char *der = NULL;
  size_t size = 0;
  cryptolens_IN_decode_base64(&error, text, &der, &size);
  if (!der || size != 1334) {
    free(der);
    return NULL;
  }
  const unsigned char *end = der;
  EVP_PKEY *key = d2i_PUBKEY(NULL, &end, (long)size);
  if (end != der + size || !key || EVP_PKEY_is_a(key, "ML-DSA-44") != 1) {
    EVP_PKEY_free(key);
    key = NULL;
  }
  free(der);
  return key;
}

static cJSON *verify_envelope(cryptolens_error_t *request_error, const char *response_json,
    EVP_PKEY *key, int ml_dsa)
{
  cryptolens_error_t error = {0};
  cJSON *response = NULL, *signed_payload = NULL;
  const cJSON *status, *payload_b64, *signature_b64;
  unsigned char *payload = NULL, *signature = NULL;
  size_t payload_size = 0, signature_size = 0;
  EVP_MD_CTX *context = NULL;
  char key_id[65];
  cJSON *claims = NULL;

  if (!response_json || !key) { return NULL; }
  response = cJSON_ParseWithOpts(response_json, NULL, 1);
  if (ml_dsa) {
    status = cJSON_GetObjectItemCaseSensitive(response, "result");
    payload_b64 = cJSON_GetObjectItemCaseSensitive(response, "signedPayload");
    signature_b64 = cJSON_GetObjectItemCaseSensitive(response, "signature");
  } else {
    /* Local RSA responses retain the legacy PascalCase envelope. */
    status = cJSON_GetObjectItem(response, "result");
    payload_b64 = cJSON_GetObjectItem(response, "licenseKey");
    signature_b64 = cJSON_GetObjectItem(response, "signature");
  }
  if (!cJSON_IsNumber(status) || status->valuedouble != 0) {
    if (request_error) {
      /* License Server uses Result for errors, even when ML-DSA was requested. */
      if (ml_dsa && !status) {
        status = cJSON_GetObjectItemCaseSensitive(response, "Result");
      }
      const cJSON *message = cJSON_GetObjectItem(response, "message");
      int reason = cJSON_IsNumber(status) && status->valuedouble != 0 && cJSON_IsString(message)
          ? cryptolens_IN_server_error_reason(message->valuestring)
          : CRYPTOLENS_ER_UNKNOWN_SERVER_REPLY;
      cryptolens_weak_set_error(request_error, CRYPTOLENS_ES_MAIN, reason, 0);
    }
    goto cleanup;
  }
  if (!cJSON_IsString(payload_b64) || !cJSON_IsString(signature_b64)) { goto cleanup; }

  cryptolens_IN_decode_base64(&error, payload_b64->valuestring, &payload, &payload_size);
  cryptolens_IN_decode_base64(&error, signature_b64->valuestring, &signature, &signature_size);
  if (!payload || !payload_size || !signature || (ml_dsa && signature_size != 2420)
      || memchr(payload, 0, payload_size) != NULL) { goto cleanup; }

  context = EVP_MD_CTX_new();
  if (!context || EVP_PKEY_is_a(key, ml_dsa ? "ML-DSA-44" : "RSA") != 1
      || EVP_DigestVerifyInit(context, NULL, ml_dsa ? NULL : EVP_sha256(), NULL, key) != 1
      || EVP_DigestVerify(context, signature, signature_size, payload, payload_size) != 1) { goto cleanup; }

  signed_payload = cJSON_ParseWithOpts((const char *)payload, NULL, 1);
  if (ml_dsa && (!public_key_id(key, key_id)
      || !string_matches(signed_payload, "format", "MLDsaV1")
      || !string_matches(signed_payload, "algorithm", "ML-DSA-44")
      || !string_matches(signed_payload, "keyId", key_id))) { goto cleanup; }

  claims = signed_payload;
  signed_payload = NULL;

cleanup:
  EVP_MD_CTX_free(context);
  cJSON_Delete(signed_payload);
  cJSON_Delete(response);
  free(payload);
  free(signature);
  return claims;
}

static char *verify_license(cryptolens_error_t *error, const char *response_json, EVP_PKEY *key,
    int product_id, const char *license_key, int ml_dsa)
{
  if (!license_key || !*license_key) { return NULL; }
  cJSON *signed_payload = verify_envelope(error, response_json, key, ml_dsa);
  const cJSON *license = ml_dsa ? cJSON_GetObjectItemCaseSensitive(signed_payload, "license") : signed_payload;
  const cJSON *product = cJSON_GetObjectItemCaseSensitive(license, "ProductId");
  char *claims = NULL;
  if (cJSON_IsNumber(product) && product->valuedouble == product_id) {
    const cJSON *field = cJSON_GetObjectItemCaseSensitive(license, "Key");
    if (!ml_dsa && error && (!field || cJSON_IsNull(field))) {
      cryptolens_weak_set_error(error, CRYPTOLENS_ES_MAIN, CRYPTOLENS_ER_LICENSE_KEY_NOT_RETURNED, 0);
    } else if (license_key_matches(field, license_key)) {
      claims = cJSON_PrintUnformatted(license);
    }
  }
  cJSON_Delete(signed_payload);
  return claims;
}

char *cryptolens_verify_local_ml_dsa_license(const char *response_json,
    const char *trusted_public_key_pem, int product_id, const char *license_key)
{
  EVP_PKEY *key = read_signing_key(trusted_public_key_pem);
  char *claims = verify_license(NULL, response_json, key, product_id, license_key, 1);
  EVP_PKEY_free(key);
  return claims;
}

char *cryptolens_verify_ml_dsa_activation_file(const char *path,
    const char *trusted_publisher_key_pem, int product_id, const char *license_key)
{
  FILE *file;
  long size;
  char *json = NULL, *claims = NULL;

  if (!path || !(file = fopen(path, "rb"))) { return NULL; }
  if (fseek(file, 0, SEEK_END) != 0 || (size = ftell(file)) <= 0
      || size > 8L * 1024 * 1024 || fseek(file, 0, SEEK_SET) != 0) { goto cleanup; }

  json = malloc((size_t)size + 1);
  if (!json || fread(json, 1, (size_t)size, file) != (size_t)size
      || fgetc(file) != EOF || ferror(file) || memchr(json, 0, (size_t)size)) { goto cleanup; }

  json[size] = '\0';
  claims = cryptolens_verify_local_ml_dsa_license(json, trusted_publisher_key_pem, product_id, license_key);

cleanup:
  fclose(file);
  free(json);
  return claims;
}

void cryptolens_free_claims(char *claims)
{
  cJSON_free(claims);
}

void cryptolens_free_ml_dsa_claims(char *claims)
{
  cryptolens_free_claims(claims);
}

static char *request_license(cryptolens_error_t *error, const char *endpoint,
    const cryptolens_license_options_t *options, const char *token, int product_id,
    const char *license_key, const char *machine_code, int floating_time_interval)
{
  char product[32], interval[32], url[2048];
  char *response = NULL, *claims = NULL;
  cryptolens_RHP_builder_t *request = NULL;

  if (!error || cryptolens_check_error(error)) { return NULL; }
  if (!options || !token || !options->public_key || product_id <= 0 || !license_key || !*license_key
      || (options->signature_algorithm != CRYPTOLENS_LICENSE_RSA
          && options->signature_algorithm != CRYPTOLENS_LICENSE_ML_DSA_44
          && options->signature_algorithm != CRYPTOLENS_LICENSE_AUTO)) {
    cryptolens_set_error(error, CRYPTOLENS_ES_MAIN, CRYPTOLENS_ER_INCORRECT_INPUT_PARAMETER, 0);
    return NULL;
  }

  if (options->server_url) {
    const char *base = options->server_url;
    size_t size = strlen(base);
    size_t scheme_length = strncmp(base, "https://", 8) == 0 ? 8
        : strncmp(base, "http://", 7) == 0 ? 7 : 0;
    while (size && base[size - 1] == '/') { --size; }
    if (!scheme_length || size <= scheme_length || base[scheme_length] == '/'
        || strpbrk(base, "@?#\\ \t\r\n") || size > 2000) {
      cryptolens_set_error(error, CRYPTOLENS_ES_MAIN, CRYPTOLENS_ER_INCORRECT_INPUT_PARAMETER, 0);
      return NULL;
    }
    snprintf(url, sizeof url, "%.*s/%s", (int)size, base, endpoint);
    endpoint = url;
  }

  EVP_PKEY *key = read_signing_key(options->public_key);
  int ml_dsa = key && EVP_PKEY_is_a(key, "ML-DSA-44") == 1;
  int rsa = key && EVP_PKEY_is_a(key, "RSA") == 1;
  if ((!ml_dsa && !rsa) || (options->signature_algorithm == CRYPTOLENS_LICENSE_ML_DSA_44 && !ml_dsa)
      || (options->signature_algorithm == CRYPTOLENS_LICENSE_RSA && !rsa)) {
    EVP_PKEY_free(key);
    cryptolens_set_error(error, CRYPTOLENS_ES_MAIN, CRYPTOLENS_ER_INCORRECT_INPUT_PARAMETER, 0);
    return NULL;
  }

  cryptolens_RH_t *handler = cryptolens_RH_new(error);
  if (!handler) {
    EVP_PKEY_free(key);
    return NULL;
  }
  request = cryptolens_RHP_new(error, handler, endpoint);
  if (request) {
    snprintf(product, sizeof product, "%d", product_id);
    cryptolens_RHP_add_form_argument(error, request, "token", token);
    cryptolens_RHP_add_form_argument(error, request, "ProductId", product);
    cryptolens_RHP_add_form_argument(error, request, "Key", license_key);
    if (ml_dsa) {
      cryptolens_RHP_add_form_argument(error, request, "LicenseFormat", "MLDsaV1");
    } else {
      cryptolens_RHP_add_form_argument(error, request, "Sign", "true");
      cryptolens_RHP_add_form_argument(error, request, "SignMethod", "1");
      cryptolens_RHP_add_form_argument(error, request, "ModelVersion", "3");
    }
    if (machine_code) {
      cryptolens_RHP_add_form_argument(error, request, "MachineCode", machine_code);
      if (floating_time_interval > 0) {
        snprintf(interval, sizeof interval, "%d", floating_time_interval);
        cryptolens_RHP_add_form_argument(error, request, "FloatingTimeInterval", interval);
      }
    }

    response = cryptolens_RHP_perform(error, request);
    if (response) {
      claims = verify_license(error, response, key, product_id, license_key, ml_dsa);
      if (!claims) { cryptolens_weak_set_error(error, CRYPTOLENS_ES_MAIN, CRYPTOLENS_ER_INVALID_SIGNATURE, 0); }
      free(response);
    }
    cryptolens_RHP_destroy(request);
  }
  cryptolens_RH_destroy(handler);
  EVP_PKEY_free(key);
  return claims;
}

char *cryptolens_key_activate(cryptolens_error_t *error, const char *token,
    const char *public_key, int product_id, const char *license_key, const char *machine_code)
{
  cryptolens_license_options_t options = {public_key, NULL, CRYPTOLENS_LICENSE_AUTO};
  return cryptolens_activate_configured(error, &options, token, product_id, license_key, machine_code, 0);
}

char *cryptolens_key_get(cryptolens_error_t *error, const char *token,
    const char *public_key, int product_id, const char *license_key)
{
  cryptolens_license_options_t options = {public_key, NULL, CRYPTOLENS_LICENSE_AUTO};
  return cryptolens_get_key_configured(error, &options, token, product_id, license_key);
}

char *cryptolens_activate_hosted_ml_dsa_license(cryptolens_error_t *error, const char *token,
    const char *trusted_publisher_key_pem, int product_id, const char *license_key, const char *machine_code)
{
  cryptolens_license_options_t options = {trusted_publisher_key_pem, NULL, CRYPTOLENS_LICENSE_ML_DSA_44};
  return cryptolens_activate_configured(error, &options, token, product_id, license_key, machine_code, 0);
}

char *cryptolens_get_hosted_ml_dsa_license(cryptolens_error_t *error, const char *token,
    const char *trusted_publisher_key_pem, int product_id, const char *license_key)
{
  cryptolens_license_options_t options = {trusted_publisher_key_pem, NULL, CRYPTOLENS_LICENSE_ML_DSA_44};
  return cryptolens_get_key_configured(error, &options, token, product_id, license_key);
}

char *cryptolens_activate_configured(cryptolens_error_t *error, const cryptolens_license_options_t *options,
    const char *token, int product_id, const char *license_key, const char *machine_code, int floating_time_interval)
{
  if (!error || cryptolens_check_error(error)) { return NULL; }

  char *configured = NULL;
  if (!machine_code) {
    configured = cryptolens_MC_get_machine_code(error);
    if (!configured) {
      cryptolens_weak_set_error(error, CRYPTOLENS_ES_MC, CRYPTOLENS_ER_INCORRECT_INPUT_PARAMETER, 0);
      return NULL;
    }
    machine_code = configured;
  }

  char *claims = request_license(error, "api/key/Activate", options, token, product_id, license_key,
      machine_code, floating_time_interval);
  if (configured) { cryptolens_MC_destroy_machine_code(configured); }
  return claims;
}

char *cryptolens_get_key_configured(cryptolens_error_t *error, const cryptolens_license_options_t *options,
    const char *token, int product_id, const char *license_key)
{
  return request_license(error, "api/key/GetKey", options, token, product_id, license_key, NULL, 0);
}
