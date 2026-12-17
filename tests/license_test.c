/* Exercise the public SDK through the loopback server in licenses.mjs. */
#include <stdio.h>
#include <string.h>
#include <cryptolens/cryptolens.h>
#include <cryptolens/machine_code_computer_static.h>

void cryptolens_MC_destroy(void);

int main(int argc, char **argv)
{
  if (argc != 5) { return 2; }
  const char *method = argv[1];
  const char *key = argv[2];
  const char *public_key = argv[3];
  const char *endpoint = argv[4];
  cryptolens_error_t error = {0};
  cryptolens_license_options_t options = {public_key, endpoint, CRYPTOLENS_LICENSE_AUTO};
  const char *token = "test+token/=&";
  char *claims = NULL;

  cryptolens_MC_set_machine_code(&error, NULL, "configured +/&");
  if (strcmp(method, "Activate") == 0) {
    claims = cryptolens_activate_configured(&error, &options, token, 1234, key, "pc & +/", 60);
  } else if (strcmp(method, "ActivateDefault") == 0) {
    claims = cryptolens_activate_configured(&error, &options, token, 1234, key, NULL, 60);
  } else if (strcmp(method, "ActivateEmpty") == 0) {
    claims = cryptolens_activate_configured(&error, &options, token, 1234, key, "", 0);
  } else if (strcmp(method, "GetKey") == 0) {
    claims = cryptolens_get_key_configured(&error, &options, token, 1234, key);
  } else if (strcmp(method, "File") == 0) {
    claims = cryptolens_verify_ml_dsa_activation_file(endpoint, public_key, 1234, key);
  } else if (strcmp(method, "RsaOnly") == 0) {
    options.signature_algorithm = CRYPTOLENS_LICENSE_RSA;
    claims = cryptolens_get_key_configured(&error, &options, token, 1234, key);
  } else if (strcmp(method, "MlDsaOnly") == 0) {
    options.signature_algorithm = CRYPTOLENS_LICENSE_ML_DSA_44;
    claims = cryptolens_get_key_configured(&error, &options, token, 1234, key);
  } else if (strcmp(method, "InvalidActivate") == 0) {
    claims = cryptolens_key_activate(&error, token, public_key, 1234, key, "pc");
  } else if (strcmp(method, "InvalidGet") == 0) {
    claims = cryptolens_key_get(&error, token, public_key, 1234, key);
  } else {
    cryptolens_MC_destroy();
    return 2;
  }
  cryptolens_MC_destroy();

  if (claims) {
    puts(claims);
    cryptolens_free_claims(claims);
  } else if (strcmp(method, "File") == 0) {
    puts("invalid file");
  } else {
    printf("error %d\n", error.reason);
  }
  return 0;
}
