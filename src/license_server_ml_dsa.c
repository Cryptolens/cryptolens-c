#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <math.h>
#include <time.h>
#include <openssl/rand.h>
#include <openssl/params.h>

#include <openssl/evp.h>
#include <openssl/pem.h>

#include "cJSON.h"
#include "cryptolens/internal/decode_base64.h"
#include "cryptolens/license_server_ml_dsa.h"
#define CRYPTOLENS_COMPILING
#include "cryptolens/request_handler.h"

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

static cJSON *verify_ml_dsa_envelope(const char *response_json,
    const char *trusted_public_key_pem, const char *format)
{
  cryptolens_error_t error = {0};
  cJSON *response = NULL, *signed_payload = NULL;
  const cJSON *status, *payload_b64, *signature_b64;
  unsigned char *payload = NULL, *signature = NULL;
  size_t payload_size = 0, signature_size = 0;
  BIO *bio = NULL;
  EVP_PKEY *key = NULL;
  EVP_MD_CTX *context = NULL;
  char key_id[65];
  cJSON *claims = NULL;

  if (!response_json || !trusted_public_key_pem
      || strlen(trusted_public_key_pem) > INT_MAX) { return NULL; }
  response = cJSON_ParseWithOpts(response_json, NULL, 1);
  status = cJSON_GetObjectItemCaseSensitive(response, "result");
  payload_b64 = cJSON_GetObjectItemCaseSensitive(response, "signedPayload");
  signature_b64 = cJSON_GetObjectItemCaseSensitive(response, "signature");
  if (!cJSON_IsNumber(status) || status->valuedouble != 0 || !cJSON_IsString(payload_b64)
      || !cJSON_IsString(signature_b64)) { goto cleanup; }

  cryptolens_IN_decode_base64(&error, payload_b64->valuestring, &payload, &payload_size);
  cryptolens_IN_decode_base64(&error, signature_b64->valuestring, &signature, &signature_size);
  if (!payload || !payload_size || !signature || signature_size != 2420
      || memchr(payload, 0, payload_size) != NULL) { goto cleanup; }

  bio = BIO_new_mem_buf(trusted_public_key_pem, (int)strlen(trusted_public_key_pem));
  if (!bio) { goto cleanup; }
  key = PEM_read_bio_PUBKEY(bio, NULL, NULL, NULL);
  context = EVP_MD_CTX_new();
  if (!key || !context || EVP_PKEY_is_a(key, "ML-DSA-44") != 1
      || EVP_DigestVerifyInit(context, NULL, NULL, NULL, key) != 1
      || EVP_DigestVerify(context, signature, signature_size, payload, payload_size) != 1
      || !public_key_id(key, key_id)) { goto cleanup; }

  signed_payload = cJSON_ParseWithOpts((const char *)payload, NULL, 1);
  if (!string_matches(signed_payload, "format", format)
      || !string_matches(signed_payload, "algorithm", "ML-DSA-44")
      || !string_matches(signed_payload, "keyId", key_id)) { goto cleanup; }

  claims = signed_payload;
  signed_payload = NULL;

cleanup:
  EVP_MD_CTX_free(context);
  EVP_PKEY_free(key);
  BIO_free(bio);
  cJSON_Delete(signed_payload);
  cJSON_Delete(response);
  free(payload);
  free(signature);
  return claims;
}

char *cryptolens_verify_local_ml_dsa_license(const char *response_json,
    const char *trusted_public_key_pem, int product_id, const char *license_key)
{
  if (!license_key || !*license_key) { return NULL; }
  cJSON *signed_payload = verify_ml_dsa_envelope(response_json, trusted_public_key_pem, "MLDsaV1");
  const cJSON *license = cJSON_GetObjectItemCaseSensitive(signed_payload, "license");
  const cJSON *product = cJSON_GetObjectItemCaseSensitive(license, "ProductId");
  char *claims = NULL;
  if (cJSON_IsNumber(product) && product->valuedouble == product_id && string_matches(license, "Key", license_key)) {
    claims = cJSON_PrintUnformatted(license);
  }
  cJSON_Delete(signed_payload);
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

void cryptolens_free_ml_dsa_claims(char *claims)
{
  cJSON_free(claims);
}

static char *request_hosted_ml_dsa_license(cryptolens_error_t *error, const char *endpoint,
    const char *token, const char *trusted_publisher_key_pem, int product_id,
    const char *license_key, const char *machine_code)
{
  char product[32];
  char *response = NULL, *claims = NULL;
  cryptolens_RHP_builder_t *request = NULL;

  if (!error || cryptolens_check_error(error)) { return NULL; }
  if (!token || !trusted_publisher_key_pem || product_id <= 0 || !license_key || !*license_key) {
    cryptolens_set_error(error, CRYPTOLENS_ES_MAIN, CRYPTOLENS_ER_INCORRECT_INPUT_PARAMETER, 0);
    return NULL;
  }

  cryptolens_RH_t *handler = cryptolens_RH_new(error);
  if (!handler) { return NULL; }
  request = cryptolens_RHP_new(error, handler, endpoint);
  if (request) {
    snprintf(product, sizeof product, "%d", product_id);
    cryptolens_RHP_add_form_argument(error, request, "token", token);
    cryptolens_RHP_add_form_argument(error, request, "ProductId", product);
    cryptolens_RHP_add_form_argument(error, request, "Key", license_key);
    cryptolens_RHP_add_form_argument(error, request, "LicenseFormat", "MLDsaV1");
    if (machine_code) {
      cryptolens_RHP_add_form_argument(error, request, "MachineCode", machine_code);
    }

    response = cryptolens_RHP_perform(error, request);
    if (response) {
      claims = cryptolens_verify_local_ml_dsa_license(response, trusted_publisher_key_pem, product_id, license_key);
      if (!claims) { cryptolens_weak_set_error(error, CRYPTOLENS_ES_MAIN, CRYPTOLENS_ER_INVALID_SIGNATURE, 0); }
      free(response);
    }
    cryptolens_RHP_destroy(request);
  }
  cryptolens_RH_destroy(handler);
  return claims;
}

char *cryptolens_activate_hosted_ml_dsa_license(cryptolens_error_t *error, const char *token,
    const char *trusted_publisher_key_pem, int product_id, const char *license_key, const char *machine_code)
{
  return request_hosted_ml_dsa_license(error, "api/key/Activate", token, trusted_publisher_key_pem,
      product_id, license_key, machine_code ? machine_code : "");
}

char *cryptolens_get_hosted_ml_dsa_license(cryptolens_error_t *error, const char *token,
    const char *trusted_publisher_key_pem, int product_id, const char *license_key)
{
  return request_hosted_ml_dsa_license(error, "api/key/GetKey", token, trusted_publisher_key_pem,
      product_id, license_key, NULL);
}

struct cryptolens_ml_dsa_approval {
  EVP_PKEY *key;
  char *parent_token;
  char *url;
  unsigned char authorization[41];
  int consumed;
};

static char *url_component(const char *value)
{
  static const char hex[] = "0123456789ABCDEF";
  const size_t size = strlen(value);
  if (size > (SIZE_MAX - 1) / 3) { return NULL; }
  char *encoded = malloc(size * 3 + 1);
  if (!encoded) { return NULL; }
  char *out = encoded;
  for (const unsigned char *p = (const unsigned char *)value; *p; ++p) {
    unsigned char ch = *p;
    if ((ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') ||
        (ch >= '0' && ch <= '9') || ch == '-' || ch == '_' || ch == '.' || ch == '~') {
      *out++ = ch;
    } else {
      *out++ = '%';
      *out++ = hex[ch >> 4];
      *out++ = hex[ch & 15];
    }
  }
  *out = 0;
  return encoded;
}

const char *cryptolens_ml_dsa_approval_url(const cryptolens_ml_dsa_approval *approval)
{
  return approval ? approval->url : NULL;
}

void cryptolens_destroy_ml_dsa_approval(cryptolens_ml_dsa_approval *approval)
{
  if (approval) {
    EVP_PKEY_free(approval->key);
    free(approval->parent_token);
    free(approval->url);
    free(approval);
  }
}

cryptolens_ml_dsa_approval *cryptolens_begin_ml_dsa_delegated_login(
    const char *parent_token, const char *machine_code, const char *app_name, int expires)
{
  if (!parent_token || !machine_code || !*machine_code || !app_name || !*app_name ||
      strlen(machine_code) > 1024 || strlen(app_name) > 1024 || expires <= 0) { return NULL; }
  cryptolens_error_t error = {0};
  unsigned char *raw_token = NULL;
  size_t raw_size = 0;
  cryptolens_IN_decode_base64(&error, parent_token, &raw_token, &raw_size);
  cJSON *parent = raw_token ? cJSON_ParseWithOpts((char *)raw_token, NULL, 1) : NULL;
  free(raw_token);
  const cJSON *id = cJSON_GetArrayItem(parent, 0);
  char *end = NULL;
  long token_id = cJSON_IsString(id) ? strtol(id->valuestring, &end, 10) : 0;
  int valid = token_id > 0 && token_id <= INT_MAX && end && *end == 0;
  cJSON_Delete(parent);
  if (!valid) { return NULL; }

  cryptolens_ml_dsa_approval *approval = calloc(1, sizeof(*approval));
  if (!approval) { return NULL; }
  approval->key = EVP_PKEY_Q_keygen(NULL, NULL, "ML-DSA-44");
  unsigned char key[1312], nonce[30], encoded_key[1753];
  size_t key_size = sizeof(key);
  if (!approval->key || EVP_PKEY_get_raw_public_key(approval->key, key, &key_size) != 1
      || key_size != sizeof(key) || RAND_bytes(nonce, sizeof(nonce)) != 1) {
    cryptolens_destroy_ml_dsa_approval(approval);
    return NULL;
  }
  EVP_EncodeBlock(encoded_key, key, sizeof(key));
  EVP_EncodeBlock(approval->authorization, nonce, sizeof(nonce));

  const char *format = "https://app.cryptolens.io/User/AuthorizeApp?Algorithm=1&TokenId=%ld&Expires=%d"
      "&PublicKey=%s&AuthorizationToken=%s&MachineCode=%s&VendorAppName=%s&Scope=%%7B%%22GetLicenseKeys%%22%%3Atrue%%7D";
  char *params[] = {url_component((char *)encoded_key), url_component((char *)approval->authorization),
      url_component(machine_code), url_component(app_name)};
  if (params[0] && params[1] && params[2] && params[3]) {
    int length = snprintf(NULL, 0, format, token_id, expires, params[0], params[1], params[2], params[3]);
    if (length > 0) {
      approval->url = malloc((size_t)length + 1);
      if (approval->url) { snprintf(approval->url, (size_t)length + 1, format, token_id, expires, params[0], params[1], params[2], params[3]); }
    }
    approval->parent_token = malloc(strlen(parent_token) + 1);
    if (approval->parent_token) { strcpy(approval->parent_token, parent_token); }
  }
  for (size_t i = 0; i < sizeof(params) / sizeof(*params); ++i) { free(params[i]); }
  if (!approval->parent_token || !approval->url) {
    cryptolens_destroy_ml_dsa_approval(approval);
    return NULL;
  }
  return approval;
}

static char *delegated_post(cryptolens_error_t *error, const char *endpoint, const char *token,
    const char *authorization, const char *date, const char *signature, const char *machine_code)
{
  if (!error || cryptolens_check_error(error) || !token) { return NULL; }
  cryptolens_RH_t *handler = cryptolens_RH_new(error);
  if (!handler) { return NULL; }
  cryptolens_RHP_builder_t *request = cryptolens_RHP_new(error, handler, endpoint);
  char *response = NULL;
  if (request) {
    cryptolens_RHP_add_form_argument(error, request, "token", token);
    if (authorization) { cryptolens_RHP_add_form_argument(error, request, "AuthorizationToken", authorization); }
    if (date) {
      cryptolens_RHP_add_form_argument(error, request, "Date", date);
      cryptolens_RHP_add_form_argument(error, request, "SignedChallenge", signature);
    }
    if (machine_code) {
      cryptolens_RHP_add_form_argument(error, request, "MachineCode", machine_code);
      cryptolens_RHP_add_form_argument(error, request, "LicenseFormat", "MLDsaV1");
    }
    response = cryptolens_RHP_perform(error, request);
    cryptolens_RHP_destroy(request);
  }
  cryptolens_RH_destroy(handler);
  return response;
}

int cryptolens_complete_ml_dsa_delegated_login(cryptolens_error_t *error,
    cryptolens_ml_dsa_approval *approval, char **token)
{
  if (!token || !approval || approval->consumed) { return -1; }
  *token = NULL;
  char *response = delegated_post(error, "api/auth/GetChallenge", approval->parent_token,
      (char *)approval->authorization, NULL, NULL, NULL);
  if (!response) { return -1; }
  cJSON *reply = cJSON_ParseWithOpts(response, NULL, 1);
  free(response);
  const cJSON *code = cJSON_GetObjectItemCaseSensitive(reply, "result");
  const cJSON *algorithm = cJSON_GetObjectItemCaseSensitive(reply, "algorithm");
  if (cJSON_IsNumber(code) && code->valuedouble == 1 &&
      string_matches(reply, "message", "The authorization request could not be found.")) {
    cJSON_Delete(reply);
    return 0;
  }

  const cJSON *challenge = cJSON_GetObjectItemCaseSensitive(reply, "challenge");
  unsigned char *raw = NULL;
  size_t raw_size = 0;
  if (cJSON_IsNumber(code) && code->valuedouble == 0 && cJSON_IsNumber(algorithm) &&
      algorithm->valuedouble == 1 && cJSON_IsString(challenge)) {
    cryptolens_IN_decode_base64(error, challenge->valuestring, &raw, &raw_size);
  }
  cJSON_Delete(reply);
  if (!raw || raw_size != 30) { free(raw); return -1; }

  time_t now = time(NULL);
  if (now == (time_t)-1) { free(raw); return -1; }
  unsigned char payload[38], signature[2420], encoded[3229];
  memcpy(payload, raw, 30);
  free(raw);
  uint64_t date = (uint64_t)now;
  for (size_t i = 0; i < 8; ++i) { payload[30 + i] = (unsigned char)(date >> (8 * i)); }

  char context_name[] = "DevolensDelegatedAccessTokenV1";
  OSSL_PARAM params[] = {OSSL_PARAM_octet_string("context-string", context_name, sizeof(context_name) - 1),
      OSSL_PARAM_END};
  EVP_MD_CTX *ctx = EVP_MD_CTX_new();
  size_t length = sizeof(signature);
  int signed_ok = ctx && EVP_DigestSignInit_ex(ctx, NULL, NULL, NULL, NULL, approval->key, params) == 1 &&
      EVP_DigestSign(ctx, signature, &length, payload, sizeof(payload)) == 1 && length == sizeof(signature);
  EVP_MD_CTX_free(ctx);
  if (!signed_ok) { return -1; }
  EVP_EncodeBlock(encoded, signature, sizeof(signature));
  char timestamp[32];
  snprintf(timestamp, sizeof(timestamp), "%llu", (unsigned long long)date);

  response = delegated_post(error, "api/auth/GetToken", approval->parent_token, (char *)approval->authorization,
      timestamp, (char *)encoded, NULL);
  if (!response) { return -1; }
  reply = cJSON_ParseWithOpts(response, NULL, 1);
  free(response);
  code = cJSON_GetObjectItemCaseSensitive(reply, "result");
  cJSON *issued = cJSON_GetObjectItemCaseSensitive(reply, "token");
  if (cJSON_IsNumber(code) && code->valuedouble == 0 && cJSON_IsString(issued) && *issued->valuestring) {
    *token = issued->valuestring;
    issued->valuestring = NULL;
    approval->consumed = 1;
  }
  cJSON_Delete(reply);
  return *token ? 1 : -1;
}

char *cryptolens_verify_ml_dsa_delegated_licenses(const char *response_json,
    const char *publisher_pem, const char *machine_code)
{
  if (!machine_code) { return NULL; }
  cJSON *signed_payload = verify_ml_dsa_envelope(response_json, publisher_pem, "MLDsaLicenseKeysV1");
  if (!signed_payload) { return NULL; }
  const cJSON *date = cJSON_GetObjectItemCaseSensitive(signed_payload, "signDate");
  const cJSON *devices = cJSON_GetObjectItemCaseSensitive(signed_payload, "activatedMachineCodes");
  const cJSON *licenses = cJSON_GetObjectItemCaseSensitive(signed_payload, "licenses");
  time_t now = time(NULL);
  char *claims = NULL;
  if (now == (time_t)-1 || !cJSON_IsNumber(date) || date->valuedouble != floor(date->valuedouble) ||
      date->valuedouble < (double)now - 300 || date->valuedouble > (double)now + 30 ||
      !cJSON_IsArray(devices) || !cJSON_IsArray(licenses)) { goto end; }
  int matched = cJSON_GetArraySize(devices) == 0;
  const cJSON *element;
  cJSON_ArrayForEach(element, devices) {
    if (!cJSON_IsString(element)) { goto end; }
    if (strcmp(element->valuestring, machine_code) == 0) { matched = 1; }
  }
  if (!matched) { goto end; }
  cJSON_ArrayForEach(element, licenses) {
    const cJSON *product = cJSON_GetObjectItemCaseSensitive(element, "ProductId");
    const cJSON *key = cJSON_GetObjectItemCaseSensitive(element, "Key");
    if (!cJSON_IsNumber(product) || product->valuedouble <= 0 ||
        product->valuedouble != floor(product->valuedouble) || !cJSON_IsString(key) ||
        key->valuestring[strspn(key->valuestring, " \t\r\n")] == 0) { goto end; }
  }
  claims = cJSON_PrintUnformatted(licenses);
end:
  cJSON_Delete(signed_payload);
  return claims;
}

char *cryptolens_get_ml_dsa_delegated_licenses(cryptolens_error_t *error, const char *token,
    const char *publisher_pem, const char *machine_code)
{
  if (!machine_code) { return NULL; }
  char *response = delegated_post(error, "api/user/GetLicenseKeys", token, NULL, NULL, NULL, machine_code);
  if (!response) { return NULL; }
  char *claims = cryptolens_verify_ml_dsa_delegated_licenses(response, publisher_pem, machine_code);
  free(response);
  return claims;
}
