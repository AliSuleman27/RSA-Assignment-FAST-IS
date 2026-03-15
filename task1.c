#include <stdio.h>
#include <string.h>
#include <openssl/bn.h>

void printBN(const char *msg, BIGNUM *a) {
    char *s = BN_bn2hex(a);
    printf("%s %s\n", msg, s);
    OPENSSL_free(s);
}

/* ── Task 1: Derive private key d ─────────────────────────── */
void task1(void) {
  	BN_CTX *ctx = BN_CTX_new();
	BIGNUM *p = BN_new();
	BIGNUM *q = BN_new();
	BIGNUM *e = BN_new();
	BIGNUM *temp_p = BN_new();
	BIGNUM *temp_q = BN_new();
	BIGNUM *one = BN_new();
	BIGNUM *trix = BN_new();
	
	BN_hex2bn(&p, "F7E75FDC469067FFDC4E847C51F452DF");
	BN_hex2bn(&q, "E85CED54AF57E53E092113E62F436F4F");
	BN_hex2bn(&e, "0D88C3");
	BN_dec2bn(&one, "1");
	
	BN_sub(temp_p, p, one);
	BN_sub(temp_q, q, one);
	BN_mul(trix, temp_p, temp_q, ctx);

	BIGNUM* res = BN_new();
	BN_mod_inverse(res, e, trix, ctx);
	BN_CTX_free(ctx);
	printBN("Private Key:", res);
}

int main() {
    task1();
    return 0;
}
