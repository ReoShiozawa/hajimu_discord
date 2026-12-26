/* Helpers shared by the Gateway and Voice transports (no network in tests). */
#ifndef HJD_WS_TRANSPORT_H
#define HJD_WS_TRANSPORT_H
#include <limits.h>
#include <stdio.h>
#ifndef _WIN32
#include <strings.h>
#endif
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <openssl/evp.h>
#include <openssl/ssl.h>
#include <openssl/x509v3.h>

static char *ws_base64(const uint8_t *bytes, int length) {
    if (length < 0 || length > (INT_MAX/4)*3-2 || (!bytes && length)) return NULL;
    size_t size=4u*(((size_t)length+2u)/3u);
    char *out=(char *)malloc(size+1u);
    if (!out) return NULL;
    if (!length) { out[0]=0; return out; }
    if (EVP_EncodeBlock((unsigned char *)out,bytes,length)!=(int)size) {
        free(out); return NULL;
    }
    return out;
}

static int ws_set_peer(SSL *ssl, const char *hostname) {
    if (!ssl || !hostname || !*hostname) return 0;
    SSL_set_hostflags(ssl,X509_CHECK_FLAG_NO_PARTIAL_WILDCARDS);
    return SSL_set1_host(ssl,hostname)==1 && SSL_set_tlsext_host_name(ssl,hostname)==1;
}

static int ws_read_exact(SSL* ssl, void *dst, int length) {
    unsigned char *p=(unsigned char *)dst;
    for(int done=0;done<length;){
        int n=SSL_read(ssl,p+done,length-done);
        if(n<=0) return 0;
        done+=n;
    }
    return 1;
}
static int ws_write_all(SSL* ssl,const void *src,int length){
    const unsigned char *p=(const unsigned char *)src;
    for(int done=0;done<length;){
        int n=SSL_write(ssl,p+done,length-done);
        if(n<=0) return 0;
        done+=n;
    }
    return 1;
}

/* RFC 6455 server acceptance: the nonce confirmation ties the response to this
 * upgrade; TLS authenticates the host. Never consume subsequent frame bytes. */
static int ws_upgrade_ok(char *headers,const char *client_key){
    char joined[80]; unsigned char digest[EVP_MAX_MD_SIZE]; unsigned int n=0;
    int m=snprintf(joined,sizeof(joined),"%s258EAFA5-E914-47DA-95CA-C5AB0DC85B11",client_key);
    if(m<0 || (size_t)m>=sizeof(joined) || !EVP_Digest(joined,(size_t)m,digest,&n,EVP_sha1(),NULL)) return 0;
    char *answer=ws_base64(digest,(int)n);
    if(!answer) return 0;
    char *line=strstr(headers,"\r\n");
    int ok=0, accepted=0, upgrade=0, connection=0;
    if(!line) goto done;
    *line=0;
    if(strncmp(headers,"HTTP/1.1 101",12)!=0 || (headers[12] && headers[12]!=' ')) goto done;
    line+=2;
    while(*line){
        char *end=strstr(line,"\r\n");
        if(!end) goto done;
        if(end==line){ ok=accepted && upgrade && connection; break; }
        *end=0;
        char *colon=strchr(line,':');
        if(!colon) goto done;
        *colon++=0;
        while(*colon==' '||*colon=='\t') ++colon;
        char *tail=end;
        while(tail>colon && (tail[-1]==' '||tail[-1]=='\t')) *--tail=0;
        if(!strcasecmp(line,"Sec-WebSocket-Accept")){
            if(accepted || strcmp(colon,answer)) goto done;
            accepted=1;
        } else if(!strcasecmp(line,"Upgrade")){
            if(!strcasecmp(colon,"websocket")) upgrade=1;
        } else if(!strcasecmp(line,"Connection")){
            for(char *t=colon;t;){
                char *next=strchr(t,','); if(next) *next++=0;
                while(*t==' '||*t=='\t') ++t;
                size_t z=strlen(t);
                while(z && (t[z-1]==' '||t[z-1]=='\t')) t[--z]=0;
                if(!strcasecmp(t,"upgrade")) connection=1;
                t=next;
            }
        }
        line=end+2;
    }
done:
    free(answer); return ok;
}
static int ws_read_upgrade(SSL *ssl,const char *key){
    char headers[8193];
    for(size_t n=0;n<sizeof(headers)-1;){
        if(!ws_read_exact(ssl,headers+n,1)) return 0;
        if(headers[n++]==0) return 0;
        if(n>=4 && !memcmp(headers+n-4,"\r\n\r\n",4)){
            headers[n]=0; return ws_upgrade_ok(headers,key);
        }
    }
    return 0;
}
#endif
