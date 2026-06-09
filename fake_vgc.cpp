// Riot Vanguard VGC ve SSA Emulator Servisi
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <sddl.h>
#include <process.h>
#include <intrin.h>
#include <bcrypt.h>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <cstdio>

#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "bcrypt.lib")

static constexpr wchar_t PIPE_NAME[]  = L"\\\\.\\pipe\\933823D3-C77B-4BAE-89D7-A92B567236BC";
static constexpr wchar_t PIPE_DACL[]  = L"D:(A;OICI;GRGW;;;WD)";
static constexpr wchar_t SVC_NAME[]   = L"vgc";

static constexpr uint32_t VGC_MAGIC      = 0x56474320;
static constexpr uint32_t VGC_RESP_MAGIC = 0x564743C0;
static constexpr uint32_t VGC_EXT_MAGIC  = 0x564743E0;
static constexpr uint32_t TLS_MAGIC      = 0x47534300;

static constexpr DWORD BUF_SIZE           = 0x2000;
static constexpr DWORD MAX_INSTANCES      = 255;
static constexpr DWORD APPEND_INTERVAL    = 41;
static constexpr DWORD IDLE_TIMEOUT_MS    = 30000;
static constexpr DWORD MAX_SESSION_MINS   = 28;
static constexpr int   BROKEN_PIPE_RETRIES = 3;
static constexpr int   OTHER_ERROR_RETRIES = 8;

static SERVICE_STATUS        g_Status       = {};
static SERVICE_STATUS_HANDLE g_StatusHandle = nullptr;
static HANDLE                g_hStopEvent   = nullptr;
static volatile bool         g_bStopping    = false;
static volatile bool         g_bHeapNoiseDone = false;
static DWORD                 g_dwTlsIndex   = TLS_OUT_OF_INDEXES;

static void GenerateHeapNoise()
{
    if (g_bHeapNoiseDone) return;
    g_bHeapNoiseDone = true;
    for (int h = 0; h < 3; ++h) {
        HANDLE heap = HeapCreate(0, 0, 0);
        if (!heap) continue;
        for (int b = 0; b < 5; ++b) {
            SIZE_T sz = 4096 + (rand() % 0x2000);
            void* blk = HeapAlloc(heap, HEAP_ZERO_MEMORY, sz);
            if (!blk) continue;
            memset(blk, 0, min(sz, (SIZE_T)64));
            if (b == 0 && sz >= 32)
                memset(blk, 0xCC, 32);
        }
    }
}

// Analizi zorlastirmak adina rastgele gecikmeler uyguluyoruz.
static void AntiTimingDelay()
{
    LARGE_INTEGER freq, start, now;
    QueryPerformanceFrequency(&freq);
    QueryPerformanceCounter(&start);
    DWORD tid = GetCurrentThreadId();
    DWORD delayMs = (tid % 3) + 2;
    for (;;) {
        QueryPerformanceCounter(&now);
        double elapsed = (double)(now.QuadPart - start.QuadPart) / freq.QuadPart * 1000.0;
        if (elapsed >= (double)delayMs) break;
        if (((int)elapsed % 5) == 0) SwitchToThread();
    }
    int iters = rand() % 1000;
    for (int i = 0; i < iters; ++i)
        _mm_pause();
}

static void CollectSystemInfo()
{
    SYSTEM_INFO si; GetSystemInfo(&si);
    MEMORYSTATUSEX msx; msx.dwLength = sizeof(msx); GlobalMemoryStatusEx(&msx);
    LARGE_INTEGER f, c; QueryPerformanceFrequency(&f); QueryPerformanceCounter(&c);
    (void)si; (void)msx; (void)f; (void)c;
}

static void TlsSessionInit()
{
    g_dwTlsIndex = TlsAlloc();
    if (g_dwTlsIndex == TLS_OUT_OF_INDEXES) return;
    void* mem = HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, 0x100);
    if (mem) {
        *(uint32_t*)((uint8_t*)mem + 16) = TLS_MAGIC;
        TlsSetValue(g_dwTlsIndex, mem);
    }
}

static void TlsSessionCleanup()
{
    if (g_dwTlsIndex != TLS_OUT_OF_INDEXES) {
        void* mem = TlsGetValue(g_dwTlsIndex);
        if (mem) HeapFree(GetProcessHeap(), 0, mem);
        TlsFree(g_dwTlsIndex);
        g_dwTlsIndex = TLS_OUT_OF_INDEXES;
    }
}

// Gelen Vanguard paketlerinin saglamasini test eden dogrulama fonksiyonu.
static bool ValidatePacket(const uint8_t* buf, DWORD size)
{
    if (size < 0x30) return false;
    if (*(const uint32_t*)buf != VGC_MAGIC) return false;
    if (*(const uint32_t*)(buf + 4) != 16) return false;

    int32_t hash = 0;

    hash += 2050938145 * (int32_t)buf[2];
    hash += 994064801  * (int32_t)buf[30];
    hash += 326702913  * (int32_t)buf[17];
    hash += 1954312449 * (int32_t)buf[35];
    hash += 790803233  * (int32_t)buf[18];
    hash += 1700710369 * (int32_t)buf[12];
    hash += 204809697  * (int32_t)buf[28];
    hash += 1359805057 * (int32_t)buf[23];
    hash += 1923893921 * (int32_t)buf[22];
    hash += 1331628417 * (int32_t)buf[31];
    hash += 288867329  * (int32_t)buf[11];
    hash += 821255521  * (int32_t)buf[32];
    hash += 1043908673 * (int32_t)buf[9];
    hash += 942687265  * (int32_t)buf[10];
    hash += 89247841   * (33 * (int32_t)buf[7] + (int32_t)buf[8]);
    hash += 67801377   * ((int32_t)buf[34] + 33 * (int32_t)buf[33]);

    hash += 33 * (9771233 * (int32_t)buf[3]
        + (int32_t)buf[42]
        + 33 * ((int32_t)buf[41]
            + 33 * ((int32_t)buf[40]
                + 33 * ((int32_t)buf[39]
                    + 33 * ((int32_t)buf[38] + 33 * (int32_t)buf[37])))));

    hash -= 1407692031 * (int32_t)buf[19];
    hash -= (int32_t)((uint32_t)2103705759u * (uint32_t)buf[16]);
    hash -= 1831214591 * (int32_t)buf[27];
    hash -= 869847455  * (int32_t)buf[24];
    hash -= 936010047  * (int32_t)buf[21];
    hash -= 1327864255 * (int32_t)buf[25];
    hash -= 1555599935 * (int32_t)buf[29];
    hash -= 300539359  * (int32_t)buf[26];
    hash -= 1718002783 * (int32_t)buf[14];
    hash -= 702813311  * (int32_t)buf[15];
    hash -= 331229983  * (int32_t)buf[36];
    hash -= 823560479  * (int32_t)buf[20];
    hash -= 859516991  * (int32_t)buf[13];
    hash -= 1038517951 * (int32_t)buf[1];

    hash += (int32_t)buf[43];
    hash -= 1301956048;

    return hash == *(const int32_t*)(buf + 40);
}

static bool ComputeHmacSha256(const uint8_t* key, DWORD keyLen,
                               const uint8_t* data, DWORD dataLen,
                               uint8_t* out, DWORD outLen)
{
    BCRYPT_ALG_HANDLE hAlg = nullptr;
    BCRYPT_HASH_HANDLE hHash = nullptr;
    bool ok = false;
    if (BCryptOpenAlgorithmProvider(&hAlg, BCRYPT_SHA256_ALGORITHM,
            nullptr, BCRYPT_ALG_HANDLE_HMAC_FLAG) >= 0) {
        if (BCryptCreateHash(hAlg, &hHash, nullptr, 0,
                (PUCHAR)key, keyLen, 0) >= 0) {
            if (BCryptHashData(hHash, (PUCHAR)data, dataLen, 0) >= 0) {
                uint8_t hashBuf[32];
                if (BCryptFinishHash(hHash, hashBuf, 32, 0) >= 0) {
                    memcpy(out, hashBuf, min(outLen, (DWORD)32));
                    ok = true;
                }
            }
            BCryptDestroyHash(hHash);
        }
        BCryptCloseAlgorithmProvider(hAlg, 0);
    }
    return ok;
}

static int32_t ComputeResponseHash(const uint8_t* resp, uint64_t tick)
{
    int32_t rh = 0;

    rh += 2050938145 * (int32_t)resp[2];
    rh += 994064801  * (int32_t)resp[30];
    rh += 326702913  * (int32_t)resp[17];
    rh += 1954312449 * (int32_t)resp[35];
    rh += 790803233  * (int32_t)resp[18];
    rh += 1700710369 * (int32_t)resp[12];
    rh += 204809697  * (int32_t)resp[28];
    rh += 1359805057 * (int32_t)resp[23];
    rh += 1923893921 * (int32_t)resp[22];
    rh += 1331628417 * (int32_t)resp[31];
    rh += 288867329  * (int32_t)resp[11];
    rh += 821255521  * (int32_t)resp[32];
    rh += 1043908673 * (int32_t)resp[9];
    rh += 942687265  * (int32_t)resp[10];
    rh += 89247841   * (33 * (int32_t)resp[7] + (int32_t)resp[8]);
    rh += 67801377   * ((int32_t)resp[34] + 33 * (int32_t)resp[33]);

    rh += 33 * (9771233 * (int32_t)resp[3]
        + (int32_t)resp[42]
        + 33 * ((int32_t)resp[41]
            + 33 * ((int32_t)resp[40]
                + 33 * ((int32_t)resp[39]
                    + 33 * ((int32_t)resp[38] + 33 * (int32_t)resp[37])))));

    rh -= 1407692031 * (int32_t)resp[19];
    rh -= (int32_t)((uint32_t)2103705759u * (uint32_t)resp[16]);
    rh -= 1831214591 * (int32_t)resp[27];
    rh -= 869847455  * (int32_t)resp[24];
    rh -= 936010047  * (int32_t)resp[21];
    rh -= 1327864255 * (int32_t)resp[25];
    rh -= 1555599935 * (int32_t)resp[29];
    rh -= 300539359  * (int32_t)resp[26];
    rh -= 1718002783 * (int32_t)resp[14];
    rh -= 702813311  * (int32_t)resp[15];
    rh -= 331229983  * (int32_t)resp[36];
    rh -= 823560479  * (int32_t)resp[20];
    rh -= 859516991  * (int32_t)resp[13];
    rh -= 1038517951 * (int32_t)resp[1];

    rh -= 936010047  * (int32_t)resp[36];
    rh -= 823560479  * (int32_t)resp[36];

    rh -= 1593348959 * (int32_t)((tick >> 48) & 0xFF);
    rh -= 1040908095 * (int32_t)((tick >> 40) & 0xFF);

    uint32_t dw12 = *(const uint32_t*)(resp + 12);
    rh -= 1194970687 * (int32_t)((dw12 >> 8) & 0xFF);
    rh -= 779327007  * (int32_t)(dw12 & 0xFF);

    rh += (int32_t)(-1074808234 + 1431734823 + 522742816 + 1696545803 - 1651480335);

    rh += (int32_t)resp[43];

    return rh;
}

static DWORD BuildResponse(const uint8_t* pkt, DWORD pktSize, uint8_t* resp)
{
    DWORD respSize = isSSA ? 0x80 : 0x40;
    memset(resp, 0, respSize);

    *(uint32_t*)(resp + 0) = VGC_RESP_MAGIC;
    *(uint32_t*)(resp + 4) = 17;

    *(uint32_t*)(resp + 8)  = *(const uint32_t*)(pkt + 8);
    *(uint32_t*)(resp + 12) = *(const uint32_t*)(pkt + 12);

    uint64_t tick = GetTickCount64();
    *(uint64_t*)(resp + 16) = tick;

    resp[24] = pkt[24];
    resp[25] = pkt[25] ^ 0x55;
    resp[26] = pkt[26] ^ 0xAA;
    resp[27] = ~pkt[27];
    resp[28] = pkt[28] ^ 0x54;
    resp[29] = pkt[29] ^ 0xA9;
    resp[30] = pkt[30] ^ 0xFE;
    resp[31] = pkt[31] ^ 0x53;
    resp[32] = pkt[32] ^ 0xA8;
    resp[33] = pkt[33] ^ 0xFD;
    resp[34] = pkt[34] ^ 0x52;
    resp[35] = pkt[35] ^ 0xA7;

    resp[36] = pkt[36] ^ 0xFC;
    resp[37] = pkt[37] ^ 0x51;
    resp[38] = pkt[38] ^ 0xA6;
    resp[39] = pkt[39] ^ 0xFB;

    resp[40] = pkt[24] ^ 0x50;
    resp[41] = pkt[25] ^ 0xA5;
    resp[42] = pkt[26] ^ 0xFA;
    resp[43] = pkt[27] ^ 0x4F;
    resp[44] = pkt[29] ^ 0xF9;
    resp[45] = pkt[30] ^ 0x4E;
    resp[46] = pkt[31] ^ 0xA3;
    resp[47] = pkt[32] ^ 0xF8;
    resp[48] = pkt[33] ^ 0x4D;
    resp[49] = pkt[34] ^ 0xA2;
    resp[50] = pkt[35] ^ 0xF7;
    resp[51] = pkt[36] ^ 0x4C;
    resp[52] = pkt[37] ^ 0xA1;
    resp[53] = pkt[38] ^ 0xF6;
    resp[54] = pkt[39] ^ 0x4B;
    resp[55] = pkt[28] ^ 0xA4;

    *(int32_t*)(resp + 56) = ComputeResponseHash(resp, tick);

    if (isSSA) {
        *(uint32_t*)(resp + 60) = VGC_EXT_MAGIC;
        uint32_t seed = 0x72696F74;
        uint8_t identData[16];
        memcpy(identData, pkt + 8, 8);
        memcpy(identData + 8, &tick, 8);
        uint8_t hwid[32];
        ComputeHmacSha256((const uint8_t*)&seed, 4, identData, 16, hwid, 32);
        memcpy(resp + 64, hwid, 32);

        int32_t extHash = ComputeResponseHash(resp, tick);
        for (int i = 64; i < 96; ++i)
            extHash += (int32_t)resp[i] * (int32_t)(i * 33 + 7);
        *(int32_t*)(resp + 120) = extHash;
        *(uint32_t*)(resp + 124) = VGC_EXT_MAGIC;
    }

    return respSize;
}

static unsigned __stdcall PipeServerThread(void*)
{
    DWORD myPid = GetCurrentProcessId();
    DWORD sessionLimit = (myPid % 0x5DC) + 3500;

    while (!g_bStopping) {
        SECURITY_ATTRIBUTES sa = {};
        sa.nLength = sizeof(sa);
        PSECURITY_DESCRIPTOR pSD = nullptr;
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            PIPE_DACL, SDDL_REVISION_1, &pSD, nullptr);
        sa.lpSecurityDescriptor = pSD;

        HANDLE hPipe = CreateNamedPipeW(
            PIPE_NAME,
            PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED,
            PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE,
            MAX_INSTANCES,
            BUF_SIZE, BUF_SIZE,
            0, &sa);

        if (hPipe == INVALID_HANDLE_VALUE) {
            if (pSD) LocalFree(pSD);
            Sleep(500);
            continue;
        }

        OVERLAPPED ov = {};
        ov.hEvent = CreateEventW(nullptr, TRUE, FALSE, nullptr);
        ConnectNamedPipe(hPipe, &ov);

        HANDLE waitHandles[2] = { ov.hEvent, g_hStopEvent };
        DWORD waitResult = WaitForMultipleObjects(2, waitHandles, FALSE, INFINITE);
        CloseHandle(ov.hEvent);

        if (waitResult != WAIT_OBJECT_0) {
            CloseHandle(hPipe);
            if (pSD) LocalFree(pSD);
            break;
        }

        GenerateHeapNoise();
        TlsSessionInit();

        LARGE_INTEGER perfFreq, sessionStart, nowQpc;
        QueryPerformanceFrequency(&perfFreq);
        QueryPerformanceCounter(&sessionStart);

        uint8_t readBuf[BUF_SIZE];
        uint8_t respBuf[0x80];
        DWORD packetCount = 0;
        int brokenErrors = 0;
        int otherErrors = 0;
        DWORD lastPacketTick = GetTickCount();

        while (!g_bStopping) {
            AntiTimingDelay();

            DWORD bytesRead = 0;
            BOOL ok = ReadFile(hPipe, readBuf, sizeof(readBuf), &bytesRead, nullptr);

            if (!ok) {
                DWORD err = GetLastError();
                if (err == ERROR_BROKEN_PIPE) {
                    if (++brokenErrors >= BROKEN_PIPE_RETRIES) break;
                } else {
                    if (++otherErrors >= OTHER_ERROR_RETRIES) break;
                }
                DWORD jitter = (GetCurrentThreadId() % 25) + 15;
                Sleep(jitter);

                if (GetTickCount() - lastPacketTick > IDLE_TIMEOUT_MS) break;
                continue;
            }

            brokenErrors = 0;
            otherErrors = 0;
            lastPacketTick = GetTickCount();
            packetCount++;

            DWORD bytesWritten = 0;

            // El sikisma (handshake) paketini kontrol ediyoruz.
            if (bytesRead >= 0x30 &&
                *(uint32_t*)readBuf == VGC_MAGIC &&
                *(uint32_t*)(readBuf + 4) == 16) {
                if (ValidatePacket(readBuf, bytesRead)) {
                    DWORD rspSz = BuildResponse(readBuf, bytesRead, respBuf);
                    WriteFile(hPipe, respBuf, rspSz, &bytesWritten, nullptr);
                }
                goto session_checks;
            }

            if (bytesRead >= 8 &&
                (*(uint32_t*)readBuf & 0xF0000000u) == 0xA0000000u) {
                *(DWORD*)(readBuf + 4) = myPid;
                if (bytesRead >= 0x10) {
                    FILETIME ft;
                    GetSystemTimeAsFileTime(&ft);
                    memcpy(readBuf + 8, &ft, sizeof(ft));
                }
                WriteFile(hPipe, readBuf, bytesRead, &bytesWritten, nullptr);
                goto session_checks;
            }

            if (packetCount % APPEND_INTERVAL == 0 &&
                bytesRead + 4 <= sizeof(readBuf)) {
                *(uint32_t*)(readBuf + bytesRead) = VGC_MAGIC;
                bytesRead += 4;
            }

            WriteFile(hPipe, readBuf, bytesRead, &bytesWritten, nullptr);

        session_checks:
            if (packetCount > sessionLimit) break;

            QueryPerformanceCounter(&nowQpc);
            double elapsedSec = (double)(nowQpc.QuadPart - sessionStart.QuadPart) / perfFreq.QuadPart;
            if (elapsedSec > MAX_SESSION_MINS * 60.0) break;

            if (packetCount % 100 == 0) CollectSystemInfo();
        }

        TlsSessionCleanup();
        FlushFileBuffers(hPipe);
        DisconnectNamedPipe(hPipe);
        CloseHandle(hPipe);
        if (pSD) LocalFree(pSD);
    }

    return 0;
}

static void WINAPI ServiceCtrlHandler(DWORD dwControl)
{
    switch (dwControl) {
    case SERVICE_CONTROL_STOP:
    case SERVICE_CONTROL_SHUTDOWN:
        g_bStopping = true;
        g_Status.dwCurrentState = SERVICE_STOP_PENDING;
        SetServiceStatus(g_StatusHandle, &g_Status);
        if (g_hStopEvent) SetEvent(g_hStopEvent);
        break;
    }
}

static void WINAPI ServiceMain(DWORD, LPWSTR*)
{
    g_StatusHandle = RegisterServiceCtrlHandlerW(SVC_NAME, ServiceCtrlHandler);
    if (!g_StatusHandle) return;

    g_Status.dwServiceType             = SERVICE_WIN32_OWN_PROCESS;
    g_Status.dwControlsAccepted        = SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN;
    g_Status.dwCurrentState            = SERVICE_RUNNING;
    SetServiceStatus(g_StatusHandle, &g_Status);

    g_hStopEvent = CreateEventW(nullptr, TRUE, FALSE, nullptr);

    HANDLE hThread = (HANDLE)_beginthreadex(nullptr, 0, PipeServerThread, nullptr, 0, nullptr);
    if (hThread) {
        WaitForSingleObject(g_hStopEvent, INFINITE);
        g_bStopping = true;
        WaitForSingleObject(hThread, 10000);
        CloseHandle(hThread);
    }

    if (g_hStopEvent) CloseHandle(g_hStopEvent);

    g_Status.dwCurrentState = SERVICE_STOPPED;
    SetServiceStatus(g_StatusHandle, &g_Status);
}

int wmain(int, wchar_t**)
{
    SERVICE_TABLE_ENTRYW svcTable[] = {
        { const_cast<LPWSTR>(SVC_NAME), ServiceMain },
        { nullptr, nullptr }
    };

    if (!StartServiceCtrlDispatcherW(svcTable)) {
        printf("[VGC-EMU] Debug mode — running pipe server in console.\n");
        g_hStopEvent = CreateEventW(nullptr, TRUE, FALSE, nullptr);
        PipeServerThread(nullptr);
        if (g_hStopEvent) CloseHandle(g_hStopEvent);
    }

    return 0;
}
