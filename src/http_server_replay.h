/* Keep the most recently accepted time step across sessions, plugin reloads,
 * clock adjustments and processes running under the same Windows account. */
#ifndef HTTP_SERVER_TOTP_REPLAY_REGISTRY_PATH
#define HTTP_SERVER_TOTP_REPLAY_REGISTRY_PATH L"Software\\voidtools\\Everything\\HTTP Server\\TOTP Replay"
#endif

#define HTTP_SERVER_REPLAY_DIGEST_CHARS 64
#define HTTP_SERVER_REPLAY_MUTEX_PREFIX L"Global\\Everything.HTTPServer.TOTP."

static int http_server_replay_digest(BCRYPT_ALG_HANDLE sha256,unsigned char *bytes,unsigned int length,WCHAR *id)
{
	static const WCHAR hex[] = L"0123456789abcdef";
	unsigned char digest[HTTP_SERVER_REPLAY_DIGEST_CHARS / 2];
	unsigned int i;
	int ok = http_server_bcrypt_hash(sha256,NULL,0,bytes,length,digest,sizeof(digest)) == 0;
	if (ok)
	{
		for (i = 0; i < sizeof(digest); i++)
		{
			id[2*i] = hex[digest[i] >> 4];
			id[2*i+1] = hex[digest[i] & 15];
		}
		id[HTTP_SERVER_REPLAY_DIGEST_CHARS] = 0;
	}
	SecureZeroMemory(digest,sizeof(digest));
	return ok;
}

static LONG http_server_read_totp_mark(HKEY key,const WCHAR *id,ULONGLONG *mark)
{
	DWORD size = sizeof(*mark), type = 0;
	LONG status = RegQueryValueExW(key,id,NULL,&type,(BYTE *)mark,&size);
	if (status == ERROR_SUCCESS && (type != REG_QWORD || size != sizeof(*mark))) return ERROR_INVALID_DATA;
	return status;
}

/* Earlier builds hashed the raw decoded key. Collect their highest mark
 * across every supported length that produces this HMAC block. */
static LONG http_server_legacy_totp_mark(HKEY key,BCRYPT_ALG_HANDLE sha256,unsigned char *block,ULONGLONG *last)
{
	WCHAR id[HTTP_SERVER_REPLAY_DIGEST_CHARS + 1];
	unsigned int length = HTTP_SERVER_TOTP_KEY_MAX;
	LONG result = ERROR_FILE_NOT_FOUND;
	while (length > HTTP_SERVER_TOTP_KEY_MIN && !block[length-1]) length--;
	for (; length <= HTTP_SERVER_TOTP_KEY_MAX; length++)
	{
		ULONGLONG mark;
		LONG status;
		if (!http_server_replay_digest(sha256,block,length,id)) return ERROR_INVALID_DATA;
		status = http_server_read_totp_mark(key,id,&mark);
		if (status == ERROR_SUCCESS)
		{
			if (result != ERROR_SUCCESS || mark > *last) *last = mark;
			result = ERROR_SUCCESS;
		}
		else if (status != ERROR_FILE_NOT_FOUND) return status;
	}
	return result;
}

/* 1 claimed, 0 already consumed, -1 unavailable, -2 clock behind watermark. */
static int http_server_update_totp_mark(HKEY key,const WCHAR *id,const WCHAR *legacy_id,
	BCRYPT_ALG_HANDLE sha256,unsigned char *block,
	ULONGLONG matched_step,ULONGLONG current_step,ULONGLONG migration_floor)
{
	ULONGLONG last = 0;
	LONG status = http_server_read_totp_mark(key,id,&last);
	int result = 1;
	if (status == ERROR_SUCCESS || status == ERROR_FILE_NOT_FOUND)
	{
		/* An older instance can have written another mark since our last login. */
		ULONGLONG legacy = 0;
		LONG legacy_status = http_server_legacy_totp_mark(key,sha256,block,&legacy);
		if (legacy_status == ERROR_SUCCESS)
		{
			if (legacy > last) last = legacy;
			status = ERROR_SUCCESS;
		}
		else if (legacy_status != ERROR_FILE_NOT_FOUND) return -1;
	}
	if (status == ERROR_SUCCESS)
	{
		if (last > current_step && last - current_step > 1) return -2;
		if (matched_step <= last) return 0;
	}
	else if (status == ERROR_FILE_NOT_FOUND)
	{
		if (migration_floor && matched_step <= migration_floor)
		{
			matched_step = migration_floor;
			result = 0;
		}
	}
	else return -1;
	status = RegSetValueExW(key,id,0,REG_QWORD,(const BYTE *)&matched_step,sizeof(matched_step));
	if (status == ERROR_SUCCESS)
		status = RegSetValueExW(key,legacy_id,0,REG_QWORD,(const BYTE *)&matched_step,sizeof(matched_step));
	if (status != ERROR_SUCCESS || RegFlushKey(key) != ERROR_SUCCESS) return -1;
	return result;
}

static HANDLE http_server_lock_totp_mark(const WCHAR *name)
{
	HANDLE mutex = CreateMutexW(NULL,FALSE,name);
	if (mutex)
	{
		DWORD waited = WaitForSingleObject(mutex,1000);
		if (waited == WAIT_OBJECT_0 || waited == WAIT_ABANDONED) return mutex;
		CloseHandle(mutex);
	}
	return NULL;
}

/* HMAC-SHA1 pads our decoded keys to one 64-byte block. Equivalent keys
 * share the versioned record and mutex. Mirror the raw-key mark for older
 * instances configured with the same decoded key. */
static int http_server_claim_totp_block(unsigned char *block,unsigned int length,ULONGLONG matched_step,
	ULONGLONG current_step,ULONGLONG migration_floor)
{
	WCHAR name[sizeof(HTTP_SERVER_REPLAY_MUTEX_PREFIX L"v2-") / sizeof(WCHAR) + HTTP_SERVER_REPLAY_DIGEST_CHARS]
		= HTTP_SERVER_REPLAY_MUTEX_PREFIX L"v2-";
	WCHAR *id = name + sizeof(HTTP_SERVER_REPLAY_MUTEX_PREFIX) / sizeof(WCHAR) - 1;
	WCHAR legacy_name[sizeof(HTTP_SERVER_REPLAY_MUTEX_PREFIX) / sizeof(WCHAR) + HTTP_SERVER_REPLAY_DIGEST_CHARS]
		= HTTP_SERVER_REPLAY_MUTEX_PREFIX;
	WCHAR *legacy_id = legacy_name + sizeof(HTTP_SERVER_REPLAY_MUTEX_PREFIX) / sizeof(WCHAR) - 1;
	BCRYPT_ALG_HANDLE sha256 = NULL;
	HANDLE mutex = NULL, legacy_mutex = NULL;
	HKEY key;
	int result = -1;

	if (length < HTTP_SERVER_TOTP_KEY_MIN || length > HTTP_SERVER_TOTP_KEY_MAX ||
		!http_server_bcrypt_open || !http_server_bcrypt_hash || !http_server_bcrypt_close) return -1;
	if (http_server_bcrypt_open(&sha256,BCRYPT_SHA256_ALGORITHM,NULL,0) != 0) goto done;
	if (!http_server_replay_digest(sha256,block,HTTP_SERVER_TOTP_KEY_MAX,id + 3)) goto done;
	if (!http_server_replay_digest(sha256,block,length,legacy_id)) goto done;
	mutex = http_server_lock_totp_mark(name);
	if (!mutex) goto done;
	/* Old instances use only the raw-key mutex. Always lock in this order. */
	legacy_mutex = http_server_lock_totp_mark(legacy_name);
	if (!legacy_mutex) goto done;
	if (RegCreateKeyExW(HKEY_CURRENT_USER,HTTP_SERVER_TOTP_REPLAY_REGISTRY_PATH,0,NULL,REG_OPTION_NON_VOLATILE,
		KEY_QUERY_VALUE | KEY_SET_VALUE | KEY_WOW64_64KEY,NULL,&key,NULL) == ERROR_SUCCESS)
	{
		result = http_server_update_totp_mark(key,id,legacy_id,sha256,block,matched_step,current_step,migration_floor);
		RegCloseKey(key);
	}
done:
	if (legacy_mutex)
	{
		ReleaseMutex(legacy_mutex);
		CloseHandle(legacy_mutex);
	}
	if (mutex)
	{
		ReleaseMutex(mutex);
		CloseHandle(mutex);
	}
	if (sha256) http_server_bcrypt_close(sha256,0);
	return result;
}

static int http_server_claim_totp_step(const unsigned char *secret,ULONGLONG matched_step,
	ULONGLONG current_step,ULONGLONG migration_floor)
{
	unsigned char block[HTTP_SERVER_TOTP_KEY_MAX] = {0};
	int result = -1;
	unsigned int length = http_server_totp_key(secret,block);
	if (length) result = http_server_claim_totp_block(block,length,matched_step,current_step,migration_floor);
	SecureZeroMemory(block,sizeof(block));
	return result;
}
