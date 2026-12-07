/* Run on Windows as a normal user. The test uses the actual DPAPI provider
 * and supplies the few Everything host callbacks needed by the storage code. */
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef unsigned char everything_plugin_utf8_t;
static everything_plugin_utf8_t *http_server_totp_secret;
#define everything_plugin_mem_alloc malloc
#define everything_plugin_mem_free free

static unsigned char *everything_plugin_utf8_string_alloc_utf8_string(const unsigned char *text)
{
	return (unsigned char *)_strdup((const char *)text);
}

static unsigned char *everything_plugin_get_setting_string(void *setting,const unsigned char *name,unsigned char *previous)
{
	if (strcmp((const char *)name,"totp_secret") || !setting) return previous;
	free(previous);
	return everything_plugin_utf8_string_alloc_utf8_string((const unsigned char *)setting);
}

static void everything_plugin_debug_printf(const unsigned char *message)
{
	fputs((const char *)message,stderr);
}

#include "../src/http_server_secret.h"

#define CHECK(condition) do { if (!(condition)) { fprintf(stderr,"Check failed at line %d\n",__LINE__); return 1; } } while (0)

int main(void)
{
	const unsigned char fixture[] = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
	unsigned char *encrypted;
	unsigned char oversized[HTTP_SERVER_MAX_SEED_TEXT + 2];

	http_server_load_seed((void *)fixture);
	CHECK(!http_server_seed_needs_migration);
	CHECK(!strcmp((const char *)http_server_totp_secret,(const char *)fixture));
	CHECK(!strncmp((const char *)http_server_stored_seed,HTTP_SERVER_DPAPI_PREFIX,sizeof(HTTP_SERVER_DPAPI_PREFIX)-1));
	CHECK(!strstr((const char *)http_server_stored_seed,(const char *)fixture));
	encrypted = everything_plugin_utf8_string_alloc_utf8_string(http_server_stored_seed);
	http_server_load_seed(encrypted);
	CHECK(!strcmp((const char *)http_server_totp_secret,(const char *)fixture));
	CHECK(!strcmp((const char *)http_server_stored_seed,(const char *)encrypted));

	memset(oversized,'A',sizeof(oversized)-1);
	oversized[sizeof(oversized)-1] = 0;
	CHECK(!http_server_store_totp_secret(oversized));
	CHECK(!strcmp((const char *)http_server_totp_secret,(const char *)fixture));
	CHECK(!strcmp((const char *)http_server_stored_seed,(const char *)encrypted));

	http_server_load_seed("dpapi1:00");
	CHECK(!*http_server_totp_secret);
	CHECK(!strcmp((const char *)http_server_stored_seed,"dpapi1:00"));
	CHECK(http_server_store_totp_secret((const unsigned char *)""));
	CHECK(!*http_server_stored_seed && !*http_server_totp_secret);

	http_server_free_secret(encrypted);
	http_server_free_secret(http_server_stored_seed);
	http_server_free_secret(http_server_totp_secret);
	puts("TOTP seed storage checks passed");
	return 0;
}
