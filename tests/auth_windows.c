/*
 * In an x64 Visual Studio developer command prompt at the repository root:
 *   cl /nologo /W4 /TC tests\auth_windows.c /Fe:auth_windows.exe
 *   auth_windows.exe
 * Requires Windows 10 or later. Only the wall and monotonic clocks are replaced.
 */
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <bcrypt.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static ULONGLONG unix_seconds = 59;
static LONGLONG elapsed_seconds = 1000;

static void test_file_time(FILETIME *time)
{
	ULARGE_INTEGER ticks;
	ticks.QuadPart = 116444736000000000ULL + unix_seconds * 10000000ULL;
	time->dwLowDateTime = ticks.LowPart;
	time->dwHighDateTime = ticks.HighPart;
}

static BOOL test_counter(LARGE_INTEGER *ticks)
{
	ticks->QuadPart = elapsed_seconds;
	return TRUE;
}

static BOOL test_frequency(LARGE_INTEGER *ticks)
{
	ticks->QuadPart = 1;
	return TRUE;
}

#define GetSystemTimeAsFileTime test_file_time
#define QueryPerformanceCounter test_counter
#define QueryPerformanceFrequency test_frequency
#include "../src/http_server_auth.h"
#include "../src/http_server_session.h"
#undef GetSystemTimeAsFileTime
#undef QueryPerformanceCounter
#undef QueryPerformanceFrequency

#define CHECK(condition) do { if (!(condition)) { \
	fprintf(stderr, "Failed on line %d: %s\n", __LINE__, #condition); exit(1); \
} } while (0)
#define RULE(text) ((const unsigned char *)(text))

static SOCKADDR_STORAGE peer_address(const char *address, ULONG scope)
{
	SOCKADDR_STORAGE result = {0};
	SOCKADDR_IN *v4 = (SOCKADDR_IN *)&result;
	SOCKADDR_IN6 *v6 = (SOCKADDR_IN6 *)&result;

	if (http_server_inet_pton(AF_INET, address, &v4->sin_addr) == 1)
	{
		v4->sin_family = AF_INET;
	}
	else
	{
		CHECK(http_server_inet_pton(AF_INET6, address, &v6->sin6_addr) == 1);
		v6->sin6_family = AF_INET6;
		v6->sin6_scope_id = scope;
	}
	return result;
}

static void test_allowlist(void)
{
	const unsigned char *range = RULE("192.0.2.[1,5,100-254]/24");
	SOCKADDR_STORAGE hit = peer_address("192.0.2.100", 0);
	SOCKADDR_STORAGE miss = peer_address("192.0.2.99", 0);
	SOCKADDR_STORAGE mapped = peer_address("::ffff:192.0.2.100", 0);
	SOCKADDR_STORAGE ipv6 = peer_address("2001:db8::5", 0);
	SOCKADDR_STORAGE link1 = peer_address("fe80::5", 12);
	SOCKADDR_STORAGE link2 = peer_address("fe80::5", 13);

	CHECK(http_server_ip_allowlist(range, &hit));
	CHECK(!http_server_ip_allowlist(range, &miss));
	CHECK(http_server_ip_allowlist(range, &mapped));
	CHECK(http_server_ip_allowlist(RULE("192.0.2.100"), &hit));
	CHECK(http_server_ip_allowlist(RULE("192.0.2.0/24"), &miss));
	CHECK(http_server_ip_allowlist(RULE("192.0.2.100, 2001:db8::/64"), &ipv6));
	CHECK(!http_server_ip_allowlist(RULE("192.0.2.100, 192.0.2.[5-1]"), &hit));
	CHECK(http_server_ip_allowlist(RULE("fe80::%12/64"), &link1));
	CHECK(!http_server_ip_allowlist(RULE("fe80::5%12"), &link2));
	CHECK(!http_server_ip_allowlist(RULE("::/0"), &link1));
	CHECK(!http_server_ip_allowlist(RULE("fe80::5"), NULL));
	CHECK(!http_server_ip_allowlist(RULE("fe80::5%4294967296"), NULL));
}

/* RFC 6238 Appendix B, SHA-1 test key, reduced to the plugin's six digits. */
static const unsigned char rfc_secret[] = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";

static void test_totp(void)
{
	ULONGLONG matched = 0;

	unix_seconds = 59;
	CHECK(http_server_totp_match(rfc_secret, 287082, &matched) && matched == 1);
	unix_seconds = 60;
	CHECK(http_server_totp_match(rfc_secret, 287082, &matched) && matched == 1);
	unix_seconds = 90;
	CHECK(!http_server_totp_verify(rfc_secret, 287082));
	unix_seconds = 1111111109;
	CHECK(http_server_totp_match(rfc_secret, 81804, &matched));
	CHECK(matched == unix_seconds / 30);
	CHECK(!http_server_totp_verify(RULE("invalid!"), 81804));
}

static void test_session(void)
{
	SOCKADDR_STORAGE peer = peer_address("192.0.2.100", 0);
	SOCKADDR_STORAGE other = peer_address("192.0.2.101", 0);
	char token[HTTP_SERVER_SESSION_TOKEN_LEN + 1];
	char duplicate[HTTP_SERVER_SESSION_TOKEN_LEN + 1];
	ULONGLONG matched;

	unix_seconds = 300;
	http_server_sessions_reset();
	CHECK(!http_server_session_issue(&peer, unix_seconds / 30, token));
	unix_seconds = 1111111109;
	CHECK(http_server_totp_match(rfc_secret, 81804, &matched));
	CHECK(http_server_session_issue(&peer, matched, token));
	CHECK(strlen(token) == HTTP_SERVER_SESSION_TOKEN_LEN);
	CHECK(http_server_session_valid(&peer, token));
	CHECK(!http_server_session_valid(&other, token));
	CHECK(!http_server_session_issue(&other, matched, duplicate));
	elapsed_seconds += HTTP_SERVER_SESSION_SECONDS;
	CHECK(!http_server_session_valid(&peer, token));
	CHECK(!http_server_session_issue(&peer, matched, duplicate));
	unix_seconds += 30;
	CHECK(http_server_session_issue(&peer, matched + 1, token));
	http_server_sessions_reset();
	CHECK(!http_server_session_valid(&peer, token));
	CHECK(!http_server_session_issue(&peer, matched + 1, duplicate));
}

static void test_throttling(void)
{
	SOCKADDR_STORAGE peer = peer_address("192.0.2.100", 0);
	SOCKADDR_STORAGE mapped = peer_address("::ffff:192.0.2.100", 0);
	SOCKADDR_STORAGE other = peer_address("192.0.2.101", 0);
	SOCKADDR_STORAGE source = peer_address("192.0.2.1", 0);
	unsigned int i;

	http_server_sessions_reset();
	for (i = 0; i < HTTP_SERVER_PEER_FAILURE_LIMIT; i++)
	{
		CHECK(http_server_login_allowed(&peer));
		http_server_login_failed(&peer);
	}
	CHECK(!http_server_login_allowed(&mapped));
	CHECK(http_server_login_allowed(&other));
	elapsed_seconds += HTTP_SERVER_LOGIN_WINDOW_SECONDS;
	CHECK(http_server_login_allowed(&peer));
	for (i = 0; i < HTTP_SERVER_ACCOUNT_FAILURE_LIMIT; i++)
	{
		((SOCKADDR_IN *)&source)->sin_addr.S_un.S_un_b.s_b4 = (BYTE)(i + 1);
		CHECK(http_server_login_allowed(&source));
		http_server_login_failed(&source);
	}
	CHECK(!http_server_login_allowed(&other));
	elapsed_seconds += HTTP_SERVER_LOGIN_WINDOW_SECONDS;
	CHECK(http_server_login_allowed(&other));
}

int main(void)
{
	http_server_auth_init();
	CHECK(http_server_inet_pton && http_server_bcrypt_open && http_server_bcrypt_close && http_server_bcrypt_hash);
	test_allowlist();
	test_totp();
	test_session();
	test_throttling();
	http_server_auth_kill();
	puts("Windows authentication regression checks passed.");
	return 0;
}
