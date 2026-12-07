/* The encrypted settings value and the usable, in-memory TOTP seed have
 * separate lifetimes. Keep an unreadable setting intact for account recovery. */
#include <wincrypt.h>
#include <dpapi.h>
#include <stdio.h>

#define HTTP_SERVER_DPAPI_PREFIX "dpapi1:"
#define HTTP_SERVER_PENDING_PREFIX "pending-migration1:"
#define HTTP_SERVER_MAX_SEED_TEXT 4096
#define HTTP_SERVER_MAX_DPAPI_BLOB 65536

static everything_plugin_utf8_t *http_server_stored_seed;
static int http_server_seed_needs_migration;
/* A nonsecret id associates a settings reload with the recovery copy still in
 * this plugin instance. A different marker must never activate that copy. */
static char http_server_migration_marker[sizeof(HTTP_SERVER_PENDING_PREFIX) + 32];

static void http_server_new_migration_marker(void)
{
	static DWORD serial;
	FILETIME time;
	GetSystemTimeAsFileTime(&time);
	snprintf(http_server_migration_marker,sizeof(http_server_migration_marker),
		HTTP_SERVER_PENDING_PREFIX "%08lx%08lx%08lx%08lx",
		(unsigned long)time.dwHighDateTime,(unsigned long)time.dwLowDateTime,
		(unsigned long)GetCurrentProcessId(),(unsigned long)++serial);
}

static int http_server_seed_migration_warning(void)
{
	if (http_server_seed_needs_migration) return 1;
	if (http_server_stored_seed && !strncmp((const char *)http_server_stored_seed,
		HTTP_SERVER_PENDING_PREFIX,sizeof(HTTP_SERVER_PENDING_PREFIX)-1)) return 2;
	return 0;
}

typedef BOOL (WINAPI *http_server_protect_data_t)(DATA_BLOB *,LPCWSTR,DATA_BLOB *,PVOID,
	CRYPTPROTECT_PROMPTSTRUCT *,DWORD,DATA_BLOB *);
typedef BOOL (WINAPI *http_server_unprotect_data_t)(DATA_BLOB *,LPWSTR *,DATA_BLOB *,PVOID,
	CRYPTPROTECT_PROMPTSTRUCT *,DWORD,DATA_BLOB *);

static void http_server_free_secret(unsigned char *value)
{
	if (value)
	{
		SecureZeroMemory(value,strlen((const char *)value));
		everything_plugin_mem_free(value);
	}
}

static int http_server_dpapi(DATA_BLOB *input, DATA_BLOB *output, int protect)
{
	BOOL result = FALSE;
	HMODULE module = LoadLibraryExW(L"crypt32.dll",NULL,LOAD_LIBRARY_SEARCH_SYSTEM32);
	if (!module) return 0;
	if (protect)
	{
		http_server_protect_data_t fn = (http_server_protect_data_t)GetProcAddress(module,"CryptProtectData");
		if (fn) result = fn(input,L"Everything HTTP Server TOTP",NULL,NULL,NULL,CRYPTPROTECT_UI_FORBIDDEN,output);
	}
	else
	{
		http_server_unprotect_data_t fn = (http_server_unprotect_data_t)GetProcAddress(module,"CryptUnprotectData");
		if (fn) result = fn(input,NULL,NULL,NULL,NULL,CRYPTPROTECT_UI_FORBIDDEN,output);
	}
	FreeLibrary(module);
	return result != FALSE;
}

static unsigned char *http_server_encrypt_seed(const unsigned char *seed)
{
	static const char hex[] = "0123456789abcdef";
	size_t length = strlen((const char *)seed);
	size_t prefix_len = sizeof(HTTP_SERVER_DPAPI_PREFIX) - 1;
	DATA_BLOB input, encrypted = {0};
	unsigned char *setting = NULL;
	DWORD i;

	if (length == 0) return everything_plugin_utf8_string_alloc_utf8_string(seed);
	if (length > HTTP_SERVER_MAX_SEED_TEXT) return NULL;
	input.pbData = (BYTE *)seed;
	input.cbData = (DWORD)length + 1;
	if (!http_server_dpapi(&input,&encrypted,1)) return NULL;
	if (encrypted.cbData && encrypted.cbData <= HTTP_SERVER_MAX_DPAPI_BLOB)
	{
		setting = everything_plugin_mem_alloc(prefix_len + encrypted.cbData * 2 + 1);
		if (setting)
		{
			memcpy(setting,HTTP_SERVER_DPAPI_PREFIX,prefix_len);
			for (i = 0; i < encrypted.cbData; i++)
			{
				setting[prefix_len + 2*i] = hex[encrypted.pbData[i] >> 4];
				setting[prefix_len + 2*i + 1] = hex[encrypted.pbData[i] & 15];
			}
			setting[prefix_len + 2*i] = 0;
		}
	}
	LocalFree(encrypted.pbData);
	return setting;
}

static int http_server_hex_value(unsigned char ch)
{
	if (ch >= '0' && ch <= '9') return ch - '0';
	if (ch >= 'a' && ch <= 'f') return ch - 'a' + 10;
	if (ch >= 'A' && ch <= 'F') return ch - 'A' + 10;
	return -1;
}

static unsigned char *http_server_decrypt_seed(const unsigned char *hex)
{
	size_t length = strlen((const char *)hex);
	DATA_BLOB input, plain = {0};
	unsigned char *seed = NULL;
	DWORD i;

	if (!length || length % 2 || length / 2 > HTTP_SERVER_MAX_DPAPI_BLOB) return NULL;
	input.cbData = (DWORD)(length / 2);
	input.pbData = everything_plugin_mem_alloc(input.cbData);
	if (!input.pbData) return NULL;
	for (i = 0; i < input.cbData; i++)
	{
		int high = http_server_hex_value(hex[2*i]);
		int low = http_server_hex_value(hex[2*i+1]);
		if (high < 0 || low < 0) break;
		input.pbData[i] = (BYTE)((high << 4) | low);
	}
	if (i == input.cbData && http_server_dpapi(&input,&plain,0))
	{
		if (plain.cbData > 1 && plain.cbData <= HTTP_SERVER_MAX_SEED_TEXT + 1 &&
			memchr(plain.pbData,0,plain.cbData) == plain.pbData + plain.cbData - 1)
		{
			seed = everything_plugin_utf8_string_alloc_utf8_string(plain.pbData);
		}
		SecureZeroMemory(plain.pbData,plain.cbData);
		LocalFree(plain.pbData);
	}
	everything_plugin_mem_free(input.pbData);
	return seed;
}

/* Stage the DPAPI value before an enrollment code is consumed. */
static int http_server_prepare_totp_secret(const unsigned char *candidate, unsigned char **plain, unsigned char **stored)
{
	*plain = NULL;
	*stored = http_server_encrypt_seed(candidate);
	if (!*stored) return 0;
	*plain = everything_plugin_utf8_string_alloc_utf8_string(candidate);
	if (!*plain)
	{
		http_server_free_secret(*stored);
		*stored = NULL;
		return 0;
	}
	return 1;
}

static void http_server_commit_totp_secret(unsigned char *plain, unsigned char *stored)
{
	http_server_free_secret(http_server_totp_secret);
	http_server_free_secret(http_server_stored_seed);
	http_server_totp_secret = plain;
	http_server_stored_seed = stored;
	http_server_seed_needs_migration = 0;
}

static int http_server_store_totp_secret(const unsigned char *candidate)
{
	unsigned char *plain, *stored;
	if (!http_server_prepare_totp_secret(candidate,&plain,&stored)) return 0;
	http_server_commit_totp_secret(plain,stored);
	return 1;
}

static void http_server_migrate_seed(void)
{
	if (http_server_seed_needs_migration && !http_server_store_totp_secret(http_server_stored_seed))
	{
		/* Keep the recovery copy until encryption succeeds. The settings writer
		 * only receives its nonsecret marker while migration is pending. */
		everything_plugin_debug_printf((const unsigned char *)"HTTP Server: unable to protect the existing TOTP key. Check the Windows user profile.\n");
	}
}

static const unsigned char *http_server_seed_for_settings(void)
{
	http_server_migrate_seed();
	if (http_server_seed_needs_migration)
	{
		return (const unsigned char *)http_server_migration_marker;
	}
	return http_server_stored_seed;
}

static void http_server_load_seed(void *settings)
{
	const size_t prefix_len = sizeof(HTTP_SERVER_DPAPI_PREFIX) - 1;
	unsigned char *plain = NULL;
	unsigned char *empty = everything_plugin_utf8_string_alloc_utf8_string((const unsigned char *)"");
	unsigned char *stored = everything_plugin_get_setting_string(settings,(const unsigned char *)"totp_secret",empty);

	if (http_server_seed_needs_migration && !strcmp((const char *)stored,http_server_migration_marker))
	{
		http_server_free_secret(stored);
		http_server_migrate_seed();
		return;
	}
	http_server_free_secret(http_server_stored_seed);
	http_server_stored_seed = stored;
	http_server_seed_needs_migration = 0;
	if (!strncmp((const char *)stored,HTTP_SERVER_DPAPI_PREFIX,prefix_len))
	{
		plain = http_server_decrypt_seed(stored + prefix_len);
		if (!plain)
		{
			everything_plugin_debug_printf((const unsigned char *)"HTTP Server: unable to unlock TOTP key in this Windows user profile.\n");
		}
	}
	else if (*stored && !strchr((const char *)stored,':'))
	{
		http_server_new_migration_marker();
		http_server_seed_needs_migration = 1;
	}
	http_server_free_secret(http_server_totp_secret);
	http_server_totp_secret = plain ? plain : everything_plugin_utf8_string_alloc_utf8_string((const unsigned char *)"");
	http_server_migrate_seed();
}
