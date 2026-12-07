/* x64 Visual Studio developer prompt from the repository root:
 * cl /nologo /TC tests\http_server_request_test.c user32.lib && http_server_request_test.exe
 * The test feeds in-memory HTTP/1.0 requests through the plugin receive callback.
 */
#define WIN32_LEAN_AND_MEAN
#define _WIN32_WINNT 0x0501
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static ULONGLONG test_seconds = 300;
static void test_file_time(FILETIME *time)
{
	ULARGE_INTEGER ticks;
	ticks.QuadPart = 116444736000000000ULL + test_seconds * 10000000ULL;
	time->dwLowDateTime = ticks.LowPart;
	time->dwHighDateTime = ticks.HighPart;
}

#define GetSystemTimeAsFileTime test_file_time
#include "../src/http_server.c"
#undef GetSystemTimeAsFileTime

#define CHECK(expr) do { if (!(expr)) { fprintf(stderr,"Line %d: %s\n",__LINE__,#expr); exit(1); } } while (0)
typedef everything_plugin_utf8_buf_t buffer_t;
typedef everything_plugin_utf8_t utf8;
static const char *input;
static char response[4096];
static http_server_t server;

static int WINAPI receive_bytes(EVERYTHING_PLUGIN_OS_WINSOCK_SOCKET socket,void *out,uintptr_t size)
{
	size_t n = strlen(input);
	(void)socket;
	if (!n) return SOCKET_ERROR;
	if (n > size) n = size;
	if (n > 97) n = 97;
	memcpy(out,input,n);
	input += n;
	return (int)n;
}

static int WINAPI would_block(void) { return WSAEWOULDBLOCK; }
static void WINAPI buf_init(buffer_t *b) { b->buf=b->stack; b->len=0; b->stack[0]=0; b->size=sizeof(b->stack); }
static void WINAPI buf_noop(buffer_t *b) { (void)b; }
static void WINAPI buf_vprintf(buffer_t *b,const utf8 *format,va_list args)
{
	int n = vsnprintf((char *)b->buf,b->size,(const char *)format,args);
	CHECK(n >= 0 && (unsigned int)n < b->size);
	b->len = n;
}
static void WINAPI buf_printf(buffer_t *b,const utf8 *format,...)
{
	va_list args;
	va_start(args,format);
	buf_vprintf(b,format,args);
	va_end(args);
}
static void WINAPI buf_copy(buffer_t *b,const utf8 *s)
{
	b->len=strlen((const char *)s);
	CHECK(b->len<b->size);
	memcpy(b->buf,s,b->len+1);
}
static void WINAPI set_path(const utf8 *s,buffer_t *b) { buf_copy(b,s); }
static void WINAPI join_path(buffer_t *b,const utf8 *base,const utf8 *name) { (void)base; buf_copy(b,name); }
static HANDLE WINAPI no_file(const utf8 *name) { (void)name; return INVALID_HANDLE_VALUE; }
static utf8 *WINAPI skip_ws(const utf8 *s) { return (utf8 *)(s+strspn((const char *)s," \t")); }
static utf8 *WINAPI replace_string(utf8 *old,const utf8 *s) { free(old); return (utf8 *)_strdup((const char *)s); }
static int WINAPI compare_ascii(const utf8 *a,const utf8 *b) { return _stricmp((const char *)a,(const char *)b); }
static uintptr_t WINAPI length_bytes(const utf8 *s) { return strlen((const char *)s); }
static void WINAPI copy_bytes(void *d,const void *s,uintptr_t n) { memcpy(d,s,n); }
static const utf8 * WINAPI label(int id) { (void)id; return (const utf8 *)"Everything"; }

static void setup(void)
{
	_http_server=&server;
	memcpy(server.strings,http_server_strings,sizeof(server.strings));
	http_server_logging_enabled=0;
	http_server_header=http_server_home=http_server_default_page=http_server_ip_whitelist=(utf8 *)"";
	http_server_username=(utf8 *)"alice";
	http_server_password=(utf8 *)"saved";
	http_server_totp_secret=(utf8 *)"GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
	http_server_totp_enabled=1;
	everything_plugin_network_recv=receive_bytes;
	everything_plugin_os_winsock_WSAGetLastError=would_block;
	everything_plugin_mem_alloc=malloc;
	everything_plugin_mem_free=free;
	everything_plugin_os_copy_memory=copy_bytes;
	everything_plugin_utf8_buf_init=buf_init;
	everything_plugin_utf8_buf_kill=buf_noop;
	everything_plugin_utf8_buf_vprintf=buf_vprintf;
	everything_plugin_utf8_buf_printf=buf_printf;
	everything_plugin_utf8_buf_copy_utf8_string=buf_copy;
	everything_plugin_utf8_buf_escape_html=buf_copy;
	everything_plugin_utf8_string_compare_nocase_s_sla=compare_ascii;
	everything_plugin_utf8_string_get_length_in_bytes=length_bytes;
	everything_plugin_utf8_string_skip_ascii_ws=skip_ws;
	everything_plugin_utf8_string_realloc_utf8_string=replace_string;
	everything_plugin_localization_get_string=label;
	everything_plugin_utf8_buf_path_canonicalize=buf_noop;
	everything_plugin_os_get_app_data_path_cat_filename=set_path;
	everything_plugin_utf8_string_get_win32_file_namespace=set_path;
	everything_plugin_utf8_buf_path_cat_filename=join_path;
	everything_plugin_os_open_file=no_file;
	http_server_auth_init();
	http_server_sessions_reset();
	test_seconds=1111111109;
}

static void request(const char *headers,const char *status)
{
	http_server_client_t client={0};
	SOCKADDR_IN *peer=(SOCKADDR_IN *)&client.peer;
	http_server_send_chunk_t *chunk;
	size_t used=0;

	peer->sin_family=AF_INET;
	CHECK(http_server_inet_pton(AF_INET,"192.0.2.5",&peer->sin_addr)==1);
	input="GET /file.gif HTTP/1.0\r\n";
	CHECK(http_server_client_update_recv(&client));
	CHECK(!client.got_header);
	input=headers;
	CHECK(http_server_client_update_recv(&client));
	CHECK(client.got_header && !client.authorization && !client.header_buffer);
	CHECK(!client.session_cookie[0] && !client.new_session_cookie[0]);
	chunk=client.send_chunk_start;
	while (chunk)
	{
		http_server_send_chunk_t *next=chunk->next;
		CHECK(used+chunk->size<sizeof(response));
		memcpy(response+used,chunk->data,chunk->size);
		used+=chunk->size;
		http_server_send_chunk_destroy(chunk);
		chunk=next;
	}
	response[used]=0;
	CHECK(!strncmp(response,status,strlen(status)));
	free(client.get);
}

int main(void)
{
	static char oversized[HTTP_SERVER_MAX_HEADER_BYTES+16];
	const char *cookie_value;
	const char *auth="Authorization: Basic YWxpY2U6MDgxODA0\r\n\r\n";
	char cookies[256];
	unsigned int failure;

	setup();
	request("\r\n","HTTP/1.0 401 ");
	request(auth,"HTTP/1.0 200 ");
	cookie_value=strstr(response,"Set-Cookie: " HTTP_SERVER_SESSION_COOKIE "=");
	CHECK(cookie_value);
	cookie_value+=sizeof("Set-Cookie: " HTTP_SERVER_SESSION_COOKIE "=")-1;
	CHECK(cookie_value[HTTP_SERVER_SESSION_TOKEN_LEN]==';');
	CHECK(strstr(cookie_value,"HttpOnly") && strstr(cookie_value,"SameSite=Strict"));
	snprintf(cookies,sizeof(cookies),"Cookie: x=ignored; " HTTP_SERVER_SESSION_COOKIE "=%.*s\r\n\r\n",
		HTTP_SERVER_SESSION_TOKEN_LEN,cookie_value);
	request(auth,"HTTP/1.0 401 ");
	request(cookies,"HTTP/1.0 200 ");
	http_server_sessions_reset();
	request(cookies,"HTTP/1.0 401 ");

	/* The RFC 6238 SHA-1 value at this step is 69279037 (six digits: 279037). */
	test_seconds = 2000000000;
	request("X-Forwarded-Proto: https\r\nAuthorization: Basic YWxpY2U6Mjc5MDM3\r\n\r\n","HTTP/1.0 200 ");
	CHECK(strstr(response,"; Secure\r\n"));
	for (failure = 0; failure < HTTP_SERVER_PEER_FAILURE_LIMIT; failure++)
	{
		request("Authorization: Basic YWxpY2U6c2F2ZWQ=\r\n\r\n","HTTP/1.0 401 ");
	}
	request("Authorization: Basic YWxpY2U6c2F2ZWQ=\r\n\r\n","HTTP/1.0 429 ");
	CHECK(strstr(response,"Retry-After: "));

	memcpy(oversized,"Authorization: ",15);
	memset(oversized+15,'x',HTTP_SERVER_MAX_AUTH_BYTES+1);
	strcpy(oversized+15+HTTP_SERVER_MAX_AUTH_BYTES+1,"\r\n\r\n");
	request(oversized,"HTTP/1.0 431 ");
	memset(oversized,'x',HTTP_SERVER_MAX_HEADER_BYTES);
	oversized[HTTP_SERVER_MAX_HEADER_BYTES]=0;
	request(oversized,"HTTP/1.0 431 ");
	http_server_totp_enabled=0;
	request("Authorization: Basic YWxpY2U6c2F2ZWQ=\r\n\r\n","HTTP/1.0 200 ");
	http_server_auth_kill();
	puts("HTTP authentication request checks passed.");
	return 0;
}
