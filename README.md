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

### Verifying ML-DSA activation files

Call `cryptolens_verify_ml_dsa_activation_file` with the downloaded `.skm` path, the trusted publisher public key in SubjectPublicKeyInfo PEM, the expected product ID, and the expected license key. The file loader accepts files up to 8 MiB and returns the verified license claims.

For a response signed by a local License Server, use `cryptolens_verify_local_ml_dsa_license` with the trusted License Server response public key. If the server forwards a hosted response, verify it with the trusted publisher public key. Apply the application's expiry, machine, and lease rules to the authenticated claims.

## ML-DSA delegated login

Build with `CRYPTOLENS_ENABLE_ML_DSA` and OpenSSL 3.5 or newer. Call `cryptolens_begin_ml_dsa_delegated_login` and open the URL from `cryptolens_ml_dsa_approval_url` in the user's browser. `cryptolens_complete_ml_dsa_delegated_login` returns `0` while pending and `1` when it returns a token. Call `cryptolens_get_ml_dsa_delegated_licenses` with the pinned publisher PEM. Free returned strings with `cryptolens_free_ml_dsa_claims` and destroy the approval with `cryptolens_destroy_ml_dsa_approval`.

Use a parent token authorized for delegated login. The approval opens in the user's browser, and only the requested GetLicenseKeys scope is included. The verified collection covers the license claims, authorized machines, and signing time. Existing RSA licensing calls keep their current behavior.


## ML-KEM offline usage uploads

Build with `-DCRYPTOLENS_ENABLE_ML_KEM=ON` and OpenSSL 3.5 or newer, then include `<cryptolens/offline_usage_mlkem.h>`. Call `cryptolens_create_ml_kem_usage_upload` with the public key, product, license, UUID, and entry array. Submit the prepared Base64 data, product and license with `cryptolens_submit_ml_kem_usage_upload`. Release the prepared data and returned JSON with `free()`.

Copy the offline usage encryption public key from the Devolens Security page. Use a new nonzero UUID for each batch of 1 to 1000 counter updates and keep the prepared upload for retries. Each entry contains a data object ID and a signed increment. Uploads go to the hosted API over HTTPS and require a token with the applicable increment or decrement scope. Check the API result and retain the batch until Devolens confirms success.
