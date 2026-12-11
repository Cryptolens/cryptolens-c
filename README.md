# Cryptolens Client API for C

This branch is under ongoing development.

## Build instructions

### Visual Studio

Build the project in `vsprojects/Cryptolens` with some platform and configuration (e.g. `Win32` and `Debug`).
This will create the `Cryptolens.lib` file in `vsprojects/Cryptolens/Cryptolens/$(Configuration)` or 
`vsprojects/Cryptolens/Cryptolens/x64/$(Configuration)` for platforms `Win32` and `x64`, respectively.

The `Cryptolens.lib` file can then be used in another project, together with the include files in the
`include/` directory. The `examples/CryptolensExamples` project is setup to build the example file
`examples/example_activate_external.c` in this way.

Thus, to build the example project, first build the library in `vsprojects/Cryptolens` and then build the example
project in `examples/CryptolensExamples`.

### CMake

There is a `CMakeLists.txt` in the root of the repository which can be used to build the library. The examples can
be built using the `CMakeLists.txt` in `examples/`.

The following commands, when ran from the root of the repository, builds the examples:
```
mkdir build
cd build
cmake ../examples
make
```

### GCC/Clang

The example file can also be build manually with GCC or Clang using the following command (run from the root of the repository):
```
gcc -Iinclude/ -Ithird_party/cJSON/ src/cryptolens.c src/data_object.c src/decode_base64.c src/error.c src/machine_code_computer_static.c src/request_handler_curl.c src/response_parser_cJSON.c src/signature_verifier_openssl.c third_party/cJSON/cJSON.c third_party/openbsd/base64.c third_party/openbsd/strlcpy.c -lcrypto -lssl -lcurl examples/example_activate.c
```

## Devolens License Server ML-DSA pilot

Build with `-DCRYPTOLENS_ENABLE_ML_DSA=ON` and OpenSSL 3.5 or later. Include `<cryptolens/license_server_ml_dsa.h>` and call `cryptolens_verify_local_ml_dsa_license` with the response JSON, pinned public key PEM, product ID and license key. Free successful results with `cryptolens_free_ml_dsa_claims`.

Request the pilot format from the on-premises License Server with `LicenseFormat=MLDsaV1` on the form POST to `Activate` or `GetKey`. Apply the application's machine, lease and expiry rules to the authenticated claims. Existing RSA requests use the established SDK methods.

## Hosted ML-DSA licenses

With ML-DSA enabled, call `cryptolens_activate_hosted_ml_dsa_license(&error, token, publisher_key_pem, product_id, license_key, machine_code)` or `cryptolens_get_hosted_ml_dsa_license(&error, token, publisher_key_pem, product_id, license_key)`. Free the returned JSON with `cryptolens_free_ml_dsa_claims`.

These methods send `LicenseFormat=MLDsaV1` to `https://api.cryptolens.io` and verify the response using your trusted publisher public key before returning claims. Use GetKey to retrieve license state without activating a device. Your application still applies its license policy to the verified claims.

## Choose the signature algorithm in configuration

The configured Activate and GetKey methods return verified claims. RSA is the default and uses PEM. To use ML-DSA-44, supply the trusted public key as a PEM string or a single line of standard Base64 containing its DER SubjectPublicKeyInfo, without the PEM header and footer. The existing ML-DSA verification helpers accept both key encodings.

The example reads the public key from an environment string. Set the token, license key, machine code and product ID for your application. For on-premises licensing, set `options.server_url` to the local License Server address, such as `http://licenses.internal:8080`. Use the publisher key for hosted or relayed signatures and the server response key for locally signed licenses. Apply the application's machine, expiry and lease policy after verification.

```c
#include <stdlib.h>
#include <cryptolens/license_server_ml_dsa.h>

cryptolens_license_options_t options = {0};
options.public_key = getenv("DEVOLENS_PUBLIC_KEY");
options.signature_algorithm = CRYPTOLENS_LICENSE_ML_DSA_44;
const char *token = getenv("DEVOLENS_TOKEN");
const char *key = getenv("DEVOLENS_LICENSE_KEY");
cryptolens_error_t error = {0};
char *claims = cryptolens_activate_configured(&error, &options, token, 1234, key, machine_code, 0);
char *current = cryptolens_get_key_configured(&error, &options, token, 1234, key);
cryptolens_free_ml_dsa_claims(claims);
cryptolens_free_ml_dsa_claims(current);
```

### Verifying ML-DSA activation files

Call `cryptolens_verify_ml_dsa_activation_file` with the downloaded `.skm` path, the trusted publisher public key in SubjectPublicKeyInfo PEM, the expected product ID, and the expected license key. The file loader accepts files up to 8 MiB and returns the verified license claims.

For a response signed by a local License Server, use `cryptolens_verify_local_ml_dsa_license` with the trusted License Server response public key. If the server forwards a hosted response, verify it with the trusted publisher public key. Apply the application's expiry, machine, and lease rules to the authenticated claims.
