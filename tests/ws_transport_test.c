#include <assert.h>
#include <stdio.h>
#include "../src/ws_transport.h"
static void encoded(const char *input,const char *expected) {
    char *actual=ws_base64((const uint8_t *)input,(int)strlen(input));
    assert(actual && strcmp(actual,expected)==0); free(actual);
}
int main(void) {
    encoded("",""); encoded("f","Zg=="); encoded("fo","Zm8="); encoded("foo","Zm9v");
    encoded("0123456789abcdef","MDEyMzQ1Njc4OWFiY2RlZg==");
    char upgrade[]="HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: keep-alive, Upgrade\r\nSec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n";
    assert(ws_upgrade_ok(upgrade,"dGhlIHNhbXBsZSBub25jZQ=="));
    SSL_CTX *ctx=SSL_CTX_new(TLS_client_method()); assert(ctx);
    SSL *ssl=SSL_new(ctx); assert(ssl);
    assert(!ws_set_peer(ssl,""));
    assert(ws_set_peer(ssl,"gateway.example.test"));
    assert(!strcmp(X509_VERIFY_PARAM_get0_host(SSL_get0_param(ssl),0),"gateway.example.test"));
    SSL_free(ssl); SSL_CTX_free(ctx);
    puts("ws transport: ok");
}
