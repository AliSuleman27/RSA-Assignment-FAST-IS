#include <stdio.h>
#include <string.h>
#include <openssl/bn.h>

void printBN(const char *msg, BIGNUM *a) {
    char *s = BN_bn2hex(a);
    printf("%s %s\n", msg, s);
    OPENSSL_free(s);
}

void task3(void) {
	BN_CTX *ctx = BN_CTX_new();								
	BIGNUM *private_key = BN_new();
	BIGNUM *public_key = BN_new();
  	BIGNUM *encoded_message = BN_new();
	BIGNUM *decoded_message = BN_new();
	
	BN_hex2bn(&encoded_message, "8C0F971DF2F3672B28811407E2DABBE1DA0FEBBBDFC7DCB67396567EA1E2493F");
	BN_hex2bn(&private_key, "74D806F9F3A62BAE331FFE3F0A68AFE35B3D2E4794148AACBC26AA381CD7D30D");
	BN_hex2bn(&public_key, "DCBFFE3E51F62E09CE7032E2677A78946A849DC4CDDE3A4D0CB81629242FB1A5");

	BN_mod_exp(decoded_message, encoded_message, private_key, public_key, ctx);
	printBN("Decrypted Message: ", decoded_message);

}


int main() {
    task3();
    return 0;
}
