/* Authentication helpers for the HTTP server. */

#include <limits.h>

#define HTTP_SERVER_TOTP_KEY_MIN 16
#define HTTP_SERVER_TOTP_KEY_MAX 64

typedef INT (WSAAPI *http_server_inet_pton_t)(INT, PCSTR, PVOID);
typedef NTSTATUS (WINAPI *http_server_bcrypt_open_t)(BCRYPT_ALG_HANDLE *, LPCWSTR, LPCWSTR, ULONG);
typedef NTSTATUS (WINAPI *http_server_bcrypt_close_t)(BCRYPT_ALG_HANDLE, ULONG);
typedef NTSTATUS (WINAPI *http_server_bcrypt_hash_t)(BCRYPT_ALG_HANDLE, PUCHAR, ULONG, PUCHAR, ULONG, PUCHAR, ULONG);

static HMODULE http_server_winsock_module;
static HMODULE http_server_bcrypt_module;
static http_server_inet_pton_t http_server_inet_pton;
static http_server_bcrypt_open_t http_server_bcrypt_open;
static http_server_bcrypt_close_t http_server_bcrypt_close;
static http_server_bcrypt_hash_t http_server_bcrypt_hash;

static void http_server_auth_init(void)
{
	http_server_winsock_module = LoadLibraryExW(L"ws2_32.dll", NULL, LOAD_LIBRARY_SEARCH_SYSTEM32);
	if (http_server_winsock_module)
	{
		http_server_inet_pton = (http_server_inet_pton_t)GetProcAddress(http_server_winsock_module, "inet_pton");
	}

	http_server_bcrypt_module = LoadLibraryExW(L"bcrypt.dll", NULL, LOAD_LIBRARY_SEARCH_SYSTEM32);
	if (http_server_bcrypt_module)
	{
		http_server_bcrypt_open = (http_server_bcrypt_open_t)GetProcAddress(http_server_bcrypt_module, "BCryptOpenAlgorithmProvider");
		http_server_bcrypt_close = (http_server_bcrypt_close_t)GetProcAddress(http_server_bcrypt_module, "BCryptCloseAlgorithmProvider");
		http_server_bcrypt_hash = (http_server_bcrypt_hash_t)GetProcAddress(http_server_bcrypt_module, "BCryptHash");
	}
}

static void http_server_auth_kill(void)
{
	if (http_server_bcrypt_module) FreeLibrary(http_server_bcrypt_module);
	if (http_server_winsock_module) FreeLibrary(http_server_winsock_module);
	http_server_bcrypt_module = NULL;
	http_server_winsock_module = NULL;
	http_server_inet_pton = NULL;
	http_server_bcrypt_open = NULL;
	http_server_bcrypt_close = NULL;
	http_server_bcrypt_hash = NULL;
}

static int http_server_ip_separator(unsigned char ch)
{
	return ch == ',' || ch == ';' || ch == ' ' || ch == '\t' || ch == '\r' || ch == '\n';
}

static int http_server_read_decimal(const unsigned char **text, unsigned int limit, unsigned int *value)
{
	const unsigned char *p = *text;
	unsigned int result = 0;

	if (*p < '0' || *p > '9') return 0;
	do
	{
		unsigned int digit = *p++ - '0';
		if (result > limit / 10 || (result == limit / 10 && digit > limit % 10)) return 0;
		result = result * 10 + digit;
	}
	while (*p >= '0' && *p <= '9');
	*text = p;
	*value = result;
	return 1;
}

/* A CIDR suffix masks fixed octets. Bracketed octets always restrict the match. */
static int http_server_ipv4_range(const unsigned char **entry, const unsigned char *remote, int *matched)
{
	const unsigned char *p = *entry;
	unsigned int octet, bits = 32;
	unsigned int fixed[4];
	int selected[4];
	int has_range = 0;
	int matches = remote != NULL;

	for (octet = 0; octet < 4; octet++)
	{
		selected[octet] = *p == '[';
		if (selected[octet])
		{
			int found = 0;
			has_range = 1;
			do
			{
				unsigned int first, last;
				p++;
				if (!http_server_read_decimal(&p,255,&first)) return 0;
				last = first;
				if (*p == '-')
				{
					p++;
					if (!http_server_read_decimal(&p,255,&last) || last < first) return 0;
				}
				if (remote && remote[octet] >= first && remote[octet] <= last) found = 1;
			}
			while (*p == ',');
			if (*p++ != ']') return 0;
			matches &= found;
		}
		else if (!http_server_read_decimal(&p,255,&fixed[octet]))
		{
			return 0;
		}

		if (octet < 3 && *p++ != '.') return 0;
	}

	if (*p == '/')
	{
		p++;
		if (!http_server_read_decimal(&p,32,&bits)) return 0;
	}
	if (!has_range || (*p && !http_server_ip_separator(*p))) return 0;

	for (octet = 0; matches && octet < 4; octet++)
	{
		unsigned int width = bits < 8 ? bits : 8;
		if (!selected[octet] && width && ((remote[octet] ^ fixed[octet]) >> (8 - width)))
		{
			matches = 0;
		}
		bits -= width;
	}

	*entry = p;
	*matched |= matches;
	return 1;
}

static int http_server_ipv4_mapped(const unsigned char *address)
{
	static const unsigned char mapped_prefix[12] = {0,0,0,0,0,0,0,0,0,0,255,255};
	return !memcmp(address,mapped_prefix,sizeof(mapped_prefix));
}

static const unsigned char *http_server_peer_ipv4(const SOCKADDR_STORAGE *peer)
{
	if (peer && peer->ss_family == AF_INET)
	{
		return (const unsigned char *)&((const SOCKADDR_IN *)peer)->sin_addr;
	}
	if (peer && peer->ss_family == AF_INET6)
	{
		const unsigned char *ipv6 = (const unsigned char *)&((const SOCKADDR_IN6 *)peer)->sin6_addr;
		if (http_server_ipv4_mapped(ipv6)) return ipv6 + 12;
	}
	return NULL;
}

static int http_server_ipv6_link_local(const unsigned char *address)
{
	return address[0] == 0xfe && (address[1] & 0xc0) == 0x80;
}

/* A NULL peer validates the entire list. An invalid list never grants access. */
static int http_server_ip_allowlist(const unsigned char *list, const SOCKADDR_STORAGE *peer)
{
	const unsigned char *ipv4 = http_server_peer_ipv4(peer);
	int matched = 0;

	while (*list)
	{
		char address[46];
		unsigned char network_bytes[16];
		unsigned char *network = network_bytes;
		const unsigned char *remote = NULL;
		const unsigned char *scan;
		unsigned int length = 0;
		unsigned int bits;
		unsigned int scope = 0;
		int family;

		if (http_server_ip_separator(*list))
		{
			list++;
			continue;
		}

		for (scan = list; *scan && !http_server_ip_separator(*scan) && *scan != '['; scan++)
		{
		}
		if (*scan == '[')
		{
			if (!http_server_ipv4_range(&list,ipv4,&matched)) return 0;
			continue;
		}

		while (*list && *list != '/' && *list != '%' && !http_server_ip_separator(*list))
		{
			if (length == sizeof(address) - 1) return 0;
			address[length++] = *list++;
		}
		address[length] = 0;

		if (!http_server_inet_pton) return 0;
		if (http_server_inet_pton(AF_INET, address, network) == 1)
		{
			family = AF_INET;
			bits = 32;
		}
		else if (http_server_inet_pton(AF_INET6, address, network) == 1)
		{
			family = AF_INET6;
			bits = 128;
		}
		else
		{
			return 0;
		}

		if (*list == '%')
		{
			list++;
			if (!http_server_read_decimal(&list,UINT_MAX,&scope) || !scope) return 0;
		}
		if (*list == '/')
		{
			unsigned int limit = bits;
			list++;
			if (!http_server_read_decimal(&list,limit,&bits)) return 0;
		}
		if (*list && !http_server_ip_separator(*list)) return 0;
		if (family == AF_INET6 && http_server_ipv6_link_local(network))
		{
			if (!scope || bits < 10) return 0;
		}
		else if (scope) return 0;

		/* A mapped prefix entirely within ::ffff:0:0/96 describes IPv4. */
		if (family == AF_INET6 && bits >= 96 && http_server_ipv4_mapped(network))
		{
			family = AF_INET;
			network += 12;
			bits -= 96;
		}
		if (family == AF_INET)
		{
			remote = ipv4;
		}
		else if (!ipv4 && peer && peer->ss_family == AF_INET6)
		{
			const SOCKADDR_IN6 *peer6 = (const SOCKADDR_IN6 *)peer;
			const unsigned char *address6 = (const unsigned char *)&peer6->sin6_addr;
			if (!http_server_ipv6_link_local(address6) || (scope && scope == peer6->sin6_scope_id))
			{
				remote = address6;
			}
		}

		if (remote && !memcmp(remote, network, bits / 8))
		{
			unsigned int remainder = bits % 8;
			if (!remainder || !((remote[bits / 8] ^ network[bits / 8]) >> (8 - remainder)))
			{
				matched = 1;
			}
		}
	}

	return !peer || matched;
}

/* Base32 secret as entered in an authenticator's manual setup screen. */
static unsigned int http_server_totp_key(const unsigned char *text, unsigned char *key)
{
	unsigned int length = 0, bits = 0, pending = 0, symbols = 0, padding = 0;

	for (; *text; text++)
	{
		unsigned char ch = *text;
		unsigned int value;
		if (ch == ' ' || ch == '\t') continue;
		if (ch == '=')
		{
			if (++padding > 6) return 0;
			continue;
		}
		if (padding) return 0;
		if (ch >= 'a' && ch <= 'z') ch -= 'a' - 'A';
		if (ch >= 'A' && ch <= 'Z') value = ch - 'A';
		else if (ch >= '2' && ch <= '7') value = ch - '2' + 26;
		else return 0;

		symbols++;
		pending = (pending << 5) | value;
		bits += 5;
		if (bits >= 8)
		{
			bits -= 8;
			if (length == HTTP_SERVER_TOTP_KEY_MAX) return 0;
			key[length++] = (unsigned char)(pending >> bits);
			pending &= (1U << bits) - 1;
		}
	}

	if (length < HTTP_SERVER_TOTP_KEY_MIN || pending || bits >= 5 || (padding && (symbols + padding) % 8)) return 0;
	return length;
}

static int http_server_totp_same_key(const unsigned char *a, const unsigned char *b)
{
	/* All accepted SHA-1 HMAC keys fit in one 64-byte block. */
	unsigned char left[HTTP_SERVER_TOTP_KEY_MAX] = {0}, right[HTTP_SERVER_TOTP_KEY_MAX] = {0};
	unsigned int n = http_server_totp_key(a,left);
	unsigned int m = http_server_totp_key(b,right);
	int equal = n && m && !memcmp(left,right,sizeof(left));
	SecureZeroMemory(left,sizeof(left));
	SecureZeroMemory(right,sizeof(right));
	return equal;
}

static int http_server_totp_code(BCRYPT_ALG_HANDLE algorithm, unsigned char *key, unsigned int length, ULONGLONG step, unsigned int *code)
{
	unsigned char counter[8];
	unsigned char digest[20];
	unsigned int i, offset;

	for (i = sizeof(counter); i > 0; i--)
	{
		counter[i - 1] = (unsigned char)step;
		step >>= 8;
	}
	if (http_server_bcrypt_hash(algorithm, key, length, counter, sizeof(counter), digest, sizeof(digest)) != 0) return 0;
	offset = digest[19] & 15;
	*code = ((((unsigned int)digest[offset] & 127) << 24) |
		((unsigned int)digest[offset + 1] << 16) |
		((unsigned int)digest[offset + 2] << 8) | digest[offset + 3]) % 1000000;
	SecureZeroMemory(digest, sizeof(digest));
	return 1;
}

static ULONGLONG http_server_totp_current_step(void)
{
	FILETIME now;
	ULARGE_INTEGER timestamp;
	GetSystemTimeAsFileTime(&now);
	timestamp.LowPart = now.dwLowDateTime;
	timestamp.HighPart = now.dwHighDateTime;
	if (timestamp.QuadPart < 116444736300000000ULL) return 0;
	return (timestamp.QuadPart - 116444736000000000ULL) / 300000000ULL;
}

/* Return 1 for a match, 0 for an incorrect code, -1 for an unusable
 * configured seed, clock or cryptography provider. Only 0 is a login failure. */
static int http_server_totp_match(const unsigned char *secret, unsigned int submitted, ULONGLONG *matched_step)
{
	BCRYPT_ALG_HANDLE algorithm;
	unsigned char key[HTTP_SERVER_TOTP_KEY_MAX];
	unsigned int length, code, offset;
	ULONGLONG step = http_server_totp_current_step();
	ULONGLONG verified = 0;
	int result = -1;

	*matched_step = 0;
	if (!step || !secret || !http_server_bcrypt_open || !http_server_bcrypt_close || !http_server_bcrypt_hash) return -1;
	length = http_server_totp_key(secret,key);
	if (length && http_server_bcrypt_open(&algorithm, BCRYPT_SHA1_ALGORITHM, NULL, BCRYPT_ALG_HANDLE_HMAC_FLAG) == 0)
	{
		result = 0;
		for (offset = 0; offset < 3; offset++)
		{
			ULONGLONG candidate = step - 1 + offset;
			if (!http_server_totp_code(algorithm,key,length,candidate,&code))
			{
				result = -1;
				break;
			}
			if (code == submitted)
			{
				result = 1;
				verified = candidate;
			}
		}
		http_server_bcrypt_close(algorithm, 0);
	}
	SecureZeroMemory(key,sizeof(key));
	if (result == 1) *matched_step = verified;
	return result;
}

static int http_server_totp_verify(const unsigned char *secret, unsigned int submitted)
{
	ULONGLONG step;
	return http_server_totp_match(secret, submitted, &step);
}
