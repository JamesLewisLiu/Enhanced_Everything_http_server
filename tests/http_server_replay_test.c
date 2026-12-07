/* Windows regression for durable TOTP claims. Each test run uses a temporary
 * HKCU subkey, shared only with the two child copies started by this test. */
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <bcrypt.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

static WCHAR registry_path[128];
#define HTTP_SERVER_TOTP_REPLAY_REGISTRY_PATH registry_path
#include "../src/http_server_auth.h"
#include "../src/http_server_replay.h"

static const unsigned char first_key[] = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
static const unsigned char alternate_spelling[] = "gezdgnbvgy3tqojq gezdgnbvgy3tqojq";
static const unsigned char other_key[] = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJR";

static int race_test(const WCHAR *run_id)
{
	WCHAR program[MAX_PATH], args[128];
	PROCESS_INFORMATION children[2] = {{0}};
	DWORD results[2] = {2,2};
	STARTUPINFOW si = {0};
	int i;
	si.cb = sizeof(si);
	if (!GetModuleFileNameW(NULL,program,MAX_PATH)) return 0;
	for (i = 0; i < 2; i++)
	{
		_snwprintf(args,128,L"replay-test worker %ls",run_id);
		if (!CreateProcessW(program,args,NULL,NULL,FALSE,0,NULL,NULL,&si,&children[i])) break;
	}
	for (i = 0; i < 2; i++)
	{
		if (children[i].hProcess)
		{
			if (WaitForSingleObject(children[i].hProcess,15000) == WAIT_OBJECT_0)
				GetExitCodeProcess(children[i].hProcess,&results[i]);
			CloseHandle(children[i].hThread);
			CloseHandle(children[i].hProcess);
		}
	}
	return (results[0] == 0 && results[1] == 1) || (results[0] == 1 && results[1] == 0);
}

#define CHECK(x) do { if (!(x)) { fprintf(stderr,"Check failed at line %d\n",__LINE__); goto cleanup; } } while (0)

int main(int argc,char **argv)
{
	WCHAR run_id[32];
	HKEY key = NULL;
	WCHAR digest[HTTP_SERVER_REPLAY_DIGEST_CHARS+1];
	int result = 1;

	http_server_auth_init();
	if (argc == 3 && !strcmp(argv[1],"worker"))
	{
		size_t length = strlen(argv[2]);
		if (!length || length >= 32 || strspn(argv[2],"0123456789-") != length) return 2;
		_snwprintf(registry_path,128,L"Software\\EverythingHTTPServerReplayTest-%hs",argv[2]);
		result = http_server_claim_totp_step(first_key,200,200,0);
		http_server_auth_kill();
		return result < 0 ? 2 : result;
	}

	_snwprintf(run_id,32,L"%lu-%lu",(unsigned long)GetCurrentProcessId(),(unsigned long)GetTickCount());
	_snwprintf(registry_path,128,L"Software\\EverythingHTTPServerReplayTest-%ls",run_id);
	CHECK(http_server_claim_totp_step(first_key,99,100,101) == 0);
	CHECK(http_server_claim_totp_step(first_key,100,100,0) == 0);
	CHECK(http_server_claim_totp_step(first_key,102,102,0) == 1);
	CHECK(http_server_claim_totp_step(alternate_spelling,102,103,0) == 0);
	CHECK(http_server_claim_totp_step(first_key,98,98,0) == -2);
	CHECK(http_server_claim_totp_step(other_key,98,98,0) == 1);
	CHECK(race_test(run_id));
	CHECK(http_server_claim_totp_step(first_key,200,200,0) == 0);

	CHECK(http_server_totp_key_id(other_key,digest));
	CHECK(RegOpenKeyExW(HKEY_CURRENT_USER,registry_path,0,KEY_SET_VALUE|KEY_WOW64_64KEY,&key) == ERROR_SUCCESS);
	CHECK(RegSetValueExW(key,digest,0,REG_BINARY,(BYTE *)"x",1) == ERROR_SUCCESS);
	CHECK(http_server_claim_totp_step(other_key,205,205,0) == -1);
	result = 0;
	puts("Cross-process TOTP replay checks passed");

cleanup:
	if (key) RegCloseKey(key);
	RegDeleteKeyExW(HKEY_CURRENT_USER,registry_path,KEY_WOW64_64KEY,0);
	http_server_auth_kill();
	return result;
}
