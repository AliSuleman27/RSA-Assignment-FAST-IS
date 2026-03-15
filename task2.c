#include <stdio.h>
#include <string.h>
#include <openssl/bn.h>

void printBN(const char *msg, BIGNUM *a) {
    char *s = BN_bn2hex(a);
    printf("%s %s\n", msg, s);
    OPENSSL_free(s);
}

void task2(void) {
	BN_CTX *ctx = BN_CTX_new();								
	BIGNUM *private_key = BN_new();
	BIGNUM *public_key = BN_new();
  	BIGNUM *encode = BN_new();
	BIGNUM *decode = BN_new();
	BIGNUM *mod = BN_new();
	BIGNUM *message = BN_new();

	BN_hex2bn(&private_key, "74D806F9F3A62BAE331FFE3F0A68AFE35B3D2E4794148AACBC26AA381CD7D30D");
	BN_hex2bn(&public_key, "DCBFFE3E51F62E09CE7032E2677A78946A849DC4CDDE3A4D0CB81629242FB1A5");
	printBN("Public Key: ", public_key);
	BN_hex2bn(&mod, "010001");
	BN_hex2bn(&message, "4120746f702073656372657421");
	printBN("Message: ", message);

	BN_mod_exp(encode, message, mod, public_key, ctx);
	printBN("Encrypted Message: ", encode);
	BN_mod_exp(decode, encode, private_key, public_key, ctx);
	printBN("Decrypted Message: ", decode);

}


int main() {
    task2();
    return 0;
}
