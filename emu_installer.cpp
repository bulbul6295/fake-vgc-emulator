// Vanguard Emulator Kurucusu (Yonetici yetkisi gerekir)
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <shlobj.h>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>

#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "shell32.lib")

enum ConColor : WORD {
    CLR_GREEN  = FOREGROUND_GREEN | FOREGROUND_INTENSITY,
    CLR_RED    = FOREGROUND_RED   | FOREGROUND_INTENSITY,
    CLR_YELLOW = FOREGROUND_RED   | FOREGROUND_GREEN | FOREGROUND_INTENSITY,
    CLR_WHITE  = FOREGROUND_RED   | FOREGROUND_GREEN | FOREGROUND_BLUE | FOREGROUND_INTENSITY,
    CLR_CYAN   = FOREGROUND_GREEN | FOREGROUND_BLUE  | FOREGROUND_INTENSITY,
};

static HANDLE g_hConsole = INVALID_HANDLE_VALUE;

static void SetColor(WORD clr) {
    SetConsoleTextAttribute(g_hConsole, clr);
}

static void PrintOK(const char* msg) {
    SetColor(CLR_GREEN);  printf("[  OK  ] "); SetColor(CLR_WHITE); printf("%s\n", msg);
}
static void PrintERR(const char* msg) {
    SetColor(CLR_RED);    printf("[ERROR ] "); SetColor(CLR_WHITE); printf("%s\n", msg);
}
static void PrintWARN(const char* msg) {
    SetColor(CLR_YELLOW); printf("[ WARN ] "); SetColor(CLR_WHITE); printf("%s\n", msg);
}
static void PrintINFO(const char* msg) {
    SetColor(CLR_WHITE);  printf("[ INFO ] %s\n", msg);
}

static DWORD RunCmd(const std::wstring& cmd, DWORD timeoutMs = 60000)
{
    std::wstring full = L"cmd.exe /c " + cmd;
    STARTUPINFOW si = {}; si.cb = sizeof(si);
    si.dwFlags = STARTF_USESHOWWINDOW;
    si.wShowWindow = SW_HIDE;
    PROCESS_INFORMATION pi = {};

    if (!CreateProcessW(nullptr, full.data(), nullptr, nullptr, FALSE,
                        CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi)) {
        return (DWORD)-1;
    }

    WaitForSingleObject(pi.hProcess, timeoutMs);
    DWORD exitCode = 0;
    GetExitCodeProcess(pi.hProcess, &exitCode);
    CloseHandle(pi.hProcess);
    CloseHandle(pi.hThread);
    return exitCode;
}

static bool SetDevOverrideEnable(DWORD val)
{
    HKEY hKey = nullptr;
    LONG rc = RegCreateKeyExW(
        HKEY_LOCAL_MACHINE,
        L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Image File Execution Options",
        0, nullptr, 0, KEY_SET_VALUE, nullptr, &hKey, nullptr);
    if (rc != ERROR_SUCCESS) return false;

    DWORD dw = val;
    rc = RegSetValueExW(hKey, L"DevOverrideEnable", 0, REG_DWORD,
                        (const BYTE*)&dw, sizeof(dw));
    RegCloseKey(hKey);
    return rc == ERROR_SUCCESS;
}

static DWORD QueryDevOverrideEnable()
{
    HKEY hKey = nullptr;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE,
            L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Image File Execution Options",
            0, KEY_QUERY_VALUE, &hKey) != ERROR_SUCCESS) return (DWORD)-1;

    DWORD val = 0, sz = sizeof(val);
    RegQueryValueExW(hKey, L"DevOverrideEnable", nullptr, nullptr, (BYTE*)&val, &sz);
    RegCloseKey(hKey);
    return val;
}

static std::wstring FindVanguardDir()
{
    const wchar_t* paths[] = {
        L"C:\\Program Files\\Riot Vanguard",
        L"D:\\Program Files\\Riot Vanguard",
        L"C:\\Program Files (x86)\\Riot Vanguard",
        L"D:\\Program Files (x86)\\Riot Vanguard",
    };
    for (auto& p : paths) {
        DWORD attr = GetFileAttributesW(p);
        if (attr != INVALID_FILE_ATTRIBUTES && (attr & FILE_ATTRIBUTE_DIRECTORY))
            return p;
    }
    return {};
}

static std::wstring GetExeDir()
{
    wchar_t buf[MAX_PATH];
    GetModuleFileNameW(nullptr, buf, MAX_PATH);
    std::wstring path(buf);
    auto pos = path.find_last_of(L"\\/");
    return (pos != std::wstring::npos) ? path.substr(0, pos) : path;
}

static bool CopyIfExists(const std::wstring& src, const std::wstring& dst)
{
    if (GetFileAttributesW(src.c_str()) == INVALID_FILE_ATTRIBUTES)
        return false;
    return CopyFileW(src.c_str(), dst.c_str(), FALSE) != 0;
}

int wmain(int, wchar_t**)
{
    g_hConsole = GetStdHandle(STD_OUTPUT_HANDLE);
    SetColor(CLR_CYAN);
    printf("\n");
    printf("  ╔══════════════════════════════════════════╗\n");
    printf("  ║     VGC Emulator Installer  v1.90.0     ║\n");
    printf("  ╚══════════════════════════════════════════╝\n");
    SetColor(CLR_WHITE);
    printf("\n");

    BOOL isAdmin = FALSE;
    SID_IDENTIFIER_AUTHORITY ntAuth = SECURITY_NT_AUTHORITY;
    PSID adminGroup = nullptr;
    AllocateAndInitializeSid(&ntAuth, 2, SECURITY_BUILTIN_DOMAIN_RID,
        DOMAIN_ALIAS_RID_ADMINS, 0, 0, 0, 0, 0, 0, &adminGroup);
    CheckTokenMembership(nullptr, adminGroup, &isAdmin);
    FreeSid(adminGroup);

    if (!isAdmin) {
        PrintERR("Bu program Yonetici (Administrator) olarak calistirilmalidir!");
        printf("\n  Sag tikla -> 'Yonetici olarak calistir' secin.\n\n");
        system("pause");
        return 1;
    }
    PrintOK("Yonetici yetkileri dogrulandi.");

    PrintINFO("Adim 1: DevOverrideEnable registry ayarlaniyor...");
    if (SetDevOverrideEnable(1))
        PrintOK("DevOverrideEnable = 1 ayarlandi.");
    else
        PrintERR("DevOverrideEnable ayarlanamadi!");

    PrintINFO("Adim 2: Vanguard islemleri sonlandiriliyor...");
    RunCmd(L"taskkill /F /IM vgtray.exe >nul 2>&1", 10000);
    RunCmd(L"taskkill /F /IM vgc.exe >nul 2>&1", 10000);
    PrintOK("Vanguard islemleri sonlandirildi.");

    // Sistemde zaten orijinal bir Vanguard varsa kaldiriyoruz.
    PrintINFO("Adim 3: Gercek Vanguard kaldiriliyor...");
    std::wstring vgDir = FindVanguardDir();
    if (!vgDir.empty()) {
        std::wstring installer = L"\"" + vgDir + L"\\installer.exe\" --quiet";
        char msg[512];
        sprintf_s(msg, "Vanguard dizini bulundu, kaldirim baslatiiliyor...");
        PrintINFO(msg);
        DWORD rc = RunCmd(installer, 60000);
        if (rc == 0)
            PrintOK("Vanguard basariyla kaldirildi.");
        else
            PrintWARN("Vanguard kaldirici baska bir kodla cikti (veya bulunamadi).");
    } else {
        PrintWARN("Vanguard kurulum dizini bulunamadi — zaten kaldirilmis olabilir.");
    }

    RunCmd(L"sc stop vgc >nul 2>&1", 10000);
    RunCmd(L"sc stop vgk >nul 2>&1", 10000);
    RunCmd(L"sc delete vgc >nul 2>&1", 10000);
    RunCmd(L"sc delete vgk >nul 2>&1", 10000);
    PrintOK("Eski vgc/vgk servisleri temizlendi.");

    PrintINFO("Adim 4: DevOverrideEnable tekrar ayarlaniyor...");
    if (SetDevOverrideEnable(1))
        PrintOK("DevOverrideEnable = 1 (yeniden) ayarlandi.");
    else
        PrintERR("DevOverrideEnable tekrar ayarlanamadi!");

    // Sahte servisi sisteme kaydediyoruz.
    PrintINFO("Adim 5: Sahte VGC servisi kuruluyor...");

    std::wstring exeDir = GetExeDir();
    std::wstring srcVgc = exeDir + L"\\vgc.exe";

    if (GetFileAttributesW(srcVgc.c_str()) == INVALID_FILE_ATTRIBUTES) {
        PrintERR("vgc.exe installer'in yaninda bulunamadi!");
        system("pause");
        return 1;
    }

    wchar_t tempPath[MAX_PATH];
    GetTempPathW(MAX_PATH, tempPath);
    std::wstring tempDir(tempPath);
    if (!tempDir.empty() && tempDir.back() == L'\\')
        tempDir.pop_back();

    std::wstring dstVgc = tempDir + L"\\vgc.exe";
    if (CopyFileW(srcVgc.c_str(), dstVgc.c_str(), FALSE))
        PrintOK("vgc.exe -> %TEMP% kopyalandi.");
    else
        PrintERR("vgc.exe kopyalanamadi!");

    const wchar_t* runtimeDlls[] = {
        L"msvcp140.dll", L"vcruntime140.dll", L"vcruntime140_1.dll",
        L"ucrtbase.dll", L"msvcp140_1.dll", L"msvcp140_2.dll"
    };
    for (auto& dll : runtimeDlls) {
        std::wstring s = exeDir + L"\\" + dll;
        std::wstring d = tempDir + L"\\" + dll;
        if (CopyIfExists(s, d)) {
            char m[256]; sprintf_s(m, "Runtime DLL kopyalandi: %ls", dll);
            PrintOK(m);
        }
    }

    std::wstring scBin = L"\"" + dstVgc + L"\"";
    std::wstring scCreate = L"sc create vgc binPath= \"" + dstVgc +
                            L"\" start= demand DisplayName= \"vService\"";

    DWORD scRc = RunCmd(scCreate, 15000);
    if (scRc == 0) {
        PrintOK("Servis 'vgc' olusturuldu.");
    } else {
        PrintWARN("Servis zaten mevcut olabilir, sc config deneniyor...");
        std::wstring scConfig = L"sc config vgc binPath= \"" + dstVgc +
                                L"\" start= demand DisplayName= \"vService\"";
        RunCmd(scConfig, 15000);
        PrintOK("Servis 'vgc' guncellendi.");
    }

    RunCmd(L"sc sidtype vgc restricted", 10000);
    PrintOK("Servis SID tipi 'restricted' olarak ayarlandi.");
    std::wstring sddlCmd =
        L"sc sdset vgc D:(A;;CCLCSWRPWPDTLOCRRC;;;SY)"
        L"(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)"
        L"(A;;CCLCSWLOCRRC;;;IU)"
        L"(A;;CCLCSWLOCRRC;;;SU)"
        L"(A;;RPLOCRRC;;;S-1-5-32-545)";
    RunCmd(sddlCmd, 10000);
    PrintOK("SDDL guvenlik tanimlayicisi ayarlandi.");

    PrintINFO("Adim 6: Dogrulama...");
    DWORD devOverride = QueryDevOverrideEnable();
    char verMsg[256];
    sprintf_s(verMsg, "DevOverrideEnable = %lu", devOverride);
    if (devOverride == 1) PrintOK(verMsg); else PrintERR(verMsg);

    PrintINFO("Servis konfigurasyonu:");
    RunCmd(L"sc qc vgc", 10000);

    printf("\n");
    SetColor(CLR_CYAN);
    printf("  ╔══════════════════════════════════════════╗\n");
    printf("  ║           Kurulum Tamamlandi!            ║\n");
    printf("  ╚══════════════════════════════════════════╝\n");
    SetColor(CLR_WHITE);
    printf("\n");
    PrintINFO("Sonraki adimlar:");
    SetColor(CLR_YELLOW);
    printf("  1. Bilgisayarinizi YENIDEN BASLATIN.\n");
    printf("  2. Yeniden baslatmadan sonra Valorant'i acin.\n");
    printf("  3. Kaldirmak icin: sc stop vgc && sc delete vgc\n");
    SetColor(CLR_WHITE);
    printf("\n");

    system("pause");
    return 0;
}
