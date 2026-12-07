/* All authentication decisions and option changes run on the server window thread. */
#define HTTP_SERVER_SESSION_TOKEN_LEN 64
#define HTTP_SERVER_SESSION_SECONDS 600
#define HTTP_SERVER_LOGIN_WINDOW_SECONDS 60
#define HTTP_SERVER_PEER_FAILURE_LIMIT 5
#define HTTP_SERVER_ACCOUNT_FAILURE_LIMIT 30

typedef NTSTATUS (WINAPI *http_server_random_t)(BCRYPT_ALG_HANDLE, PUCHAR, ULONG, ULONG);

typedef struct
{
	int family;
	unsigned char address[16];
	ULONG scope;
} http_server_peer_key_t;

typedef struct
{
	http_server_peer_key_t peer;
	char token[HTTP_SERVER_SESSION_TOKEN_LEN + 1];
	ULONGLONG expires;
} http_server_session_t;

typedef struct
{
	http_server_peer_key_t peer;
	unsigned int failures;
	ULONGLONG expires;
} http_server_login_limit_t;

static http_server_session_t http_server_sessions[32];
static http_server_login_limit_t http_server_peer_limits[HTTP_SERVER_ACCOUNT_FAILURE_LIMIT * 2];
static http_server_login_limit_t http_server_account_limit;
static ULONGLONG http_server_last_login_step;
static int http_server_login_clock_initialized;
static http_server_random_t http_server_random_bytes;

static int http_server_peer_key(const SOCKADDR_STORAGE *peer, http_server_peer_key_t *key)
{
	const unsigned char *ipv4 = http_server_peer_ipv4(peer);

	memset(key,0,sizeof(*key));
	if (ipv4)
	{
		key->family = AF_INET;
		memcpy(key->address,ipv4,4);
	}
	else if (peer && peer->ss_family == AF_INET6)
	{
		const SOCKADDR_IN6 *ipv6 = (const SOCKADDR_IN6 *)peer;
		key->family = AF_INET6;
		key->scope = ipv6->sin6_scope_id;
		memcpy(key->address,&ipv6->sin6_addr,16);
	}
	else return 0;
	return 1;
}

/* Monotonic seconds keep cookie/lockout lifetimes independent of UTC adjustments. */
static ULONGLONG http_server_elapsed_seconds(void)
{
	LARGE_INTEGER ticks, frequency;
	if (!QueryPerformanceFrequency(&frequency) || frequency.QuadPart <= 0 ||
		!QueryPerformanceCounter(&ticks) || ticks.QuadPart < 0) return (ULONGLONG)-1;
	return (ULONGLONG)(ticks.QuadPart / frequency.QuadPart);
}

static void http_server_sessions_reset(void)
{
	ULONGLONG step;
	SecureZeroMemory(http_server_sessions,sizeof(http_server_sessions));
	memset(http_server_peer_limits,0,sizeof(http_server_peer_limits));
	memset(&http_server_account_limit,0,sizeof(http_server_account_limit));
	http_server_random_bytes = http_server_bcrypt_module ?
		(http_server_random_t)GetProcAddress(http_server_bcrypt_module,"BCryptGenRandom") : NULL;

	/* An earlier process could have accepted any step up to startup + 1. */
	if (!http_server_login_clock_initialized)
	{
		step = http_server_totp_current_step();
		if (step)
		{
			http_server_last_login_step = step + 1;
			http_server_login_clock_initialized = 1;
		}
	}
}

static http_server_login_limit_t *http_server_peer_limit(const http_server_peer_key_t *key, ULONGLONG now)
{
	http_server_login_limit_t *available = NULL;
	size_t i;
	for (i = 0; i < sizeof(http_server_peer_limits) / sizeof(http_server_peer_limits[0]); i++)
	{
		http_server_login_limit_t *limit = &http_server_peer_limits[i];
		if (limit->expires <= now) available = limit;
		else if (!memcmp(&limit->peer,key,sizeof(*key))) return limit;
	}
	return available;
}

static int http_server_login_allowed(const SOCKADDR_STORAGE *peer)
{
	http_server_peer_key_t key;
	http_server_login_limit_t *limit;
	ULONGLONG now = http_server_elapsed_seconds();
	if (now == (ULONGLONG)-1 || !http_server_peer_key(peer,&key)) return 0;
	if (http_server_account_limit.expires > now &&
		http_server_account_limit.failures >= HTTP_SERVER_ACCOUNT_FAILURE_LIMIT) return 0;
	limit = http_server_peer_limit(&key,now);
	return limit && (limit->expires <= now || limit->failures < HTTP_SERVER_PEER_FAILURE_LIMIT);
}

static void http_server_record_failure(http_server_login_limit_t *limit, ULONGLONG now)
{
	if (limit->expires <= now)
	{
		limit->expires = now + HTTP_SERVER_LOGIN_WINDOW_SECONDS;
		limit->failures = 0;
	}
	limit->failures++;
}

static void http_server_login_failed(const SOCKADDR_STORAGE *peer)
{
	http_server_peer_key_t key;
	http_server_login_limit_t *limit;
	ULONGLONG now = http_server_elapsed_seconds();
	if (now == (ULONGLONG)-1 || !http_server_peer_key(peer,&key)) return;
	http_server_record_failure(&http_server_account_limit,now);
	limit = http_server_peer_limit(&key,now);
	if (limit)
	{
		limit->peer = key;
		http_server_record_failure(limit,now);
	}
}

static int http_server_session_issue(const SOCKADDR_STORAGE *peer, ULONGLONG matched_step, char *token)
{
	static const char hex[] = "0123456789abcdef";
	unsigned char bytes[HTTP_SERVER_SESSION_TOKEN_LEN / 2];
	http_server_peer_key_t key;
	ULONGLONG now = http_server_elapsed_seconds();
	size_t i;

	if (now == (ULONGLONG)-1 || !http_server_peer_key(peer,&key) || !http_server_random_bytes ||
		!http_server_login_clock_initialized || matched_step <= http_server_last_login_step) return 0;

	for (i = 0; i < sizeof(http_server_sessions) / sizeof(http_server_sessions[0]); i++)
	{
		http_server_session_t *session = &http_server_sessions[i];
		size_t j;
		if (session->expires > now) continue;
		if (http_server_random_bytes(NULL,bytes,sizeof(bytes),BCRYPT_USE_SYSTEM_PREFERRED_RNG) != 0) return 0;
		for (j = 0; j < sizeof(bytes); j++)
		{
			token[2*j] = hex[bytes[j] >> 4];
			token[2*j+1] = hex[bytes[j] & 15];
		}
		token[HTTP_SERVER_SESSION_TOKEN_LEN] = '\0';
		SecureZeroMemory(bytes,sizeof(bytes));
		memcpy(session->token,token,sizeof(session->token));
		session->peer = key;
		session->expires = now + HTTP_SERVER_SESSION_SECONDS;
		http_server_last_login_step = matched_step;
		return 1;
	}
	return 0;
}

static int http_server_session_valid(const SOCKADDR_STORAGE *peer, const char *token)
{
	http_server_peer_key_t key;
	ULONGLONG now = http_server_elapsed_seconds();
	size_t i;

	if (!token || strlen(token) != HTTP_SERVER_SESSION_TOKEN_LEN ||
		now == (ULONGLONG)-1 || !http_server_peer_key(peer,&key)) return 0;

	for (i = 0; i < sizeof(http_server_sessions) / sizeof(http_server_sessions[0]); i++)
	{
		const http_server_session_t *session = &http_server_sessions[i];
		unsigned int mismatch = 0;
		size_t j;
		if (session->expires <= now || memcmp(&session->peer,&key,sizeof(key))) continue;
		for (j = 0; j < HTTP_SERVER_SESSION_TOKEN_LEN; j++)
		{
			mismatch |= (unsigned char)session->token[j] ^ (unsigned char)token[j];
		}
		if (!mismatch) return 1;
	}
	return 0;
}
