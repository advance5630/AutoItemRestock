#include <windows.h>
#include <cstdint>
#include <cstring>

struct Block
{
    uint8_t savedDl;
};

bool WriteMemory(void* dst, const void* src, size_t size)
{
    DWORD oldProtect{};
    if (!VirtualProtect(dst, size, PAGE_EXECUTE_READWRITE, &oldProtect))
        return false;

    std::memcpy(dst, src, size);
    FlushInstructionCache(GetCurrentProcess(), dst, size);

    DWORD dummy{};
    VirtualProtect(dst, size, oldProtect, &dummy);
    return true;
}

static void* AllocNear(void* target, size_t size)
{
    SYSTEM_INFO si{};
    GetSystemInfo(&si);

    const size_t gran = si.dwAllocationGranularity;
    uintptr_t start = (uintptr_t)target;

    uintptr_t minAddr = start - 0x7FFFFFFF;
    uintptr_t maxAddr = start + 0x7FFFFFFF;

    minAddr &= ~(gran - 1);
    maxAddr &= ~(gran - 1);

    // 交互に近い方から探す
    for (size_t offset = 0; offset <= 0x7FFFFFFF; offset += gran)
    {
        uintptr_t down = start - offset;
        if (down >= minAddr)
        {
            void* p = VirtualAlloc((void*)down, size,
                MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
            if (p) return p;
        }

        uintptr_t up = start + offset;
        if (up <= maxAddr)
        {
            void* p = VirtualAlloc((void*)up, size,
                MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
            if (p) return p;
        }
    }

    return nullptr;
}

static bool Patch()
{
    static bool once = false;
    if (once) return true;
    once = true;

    uintptr_t base = (uintptr_t)GetModuleHandleA("MonsterHunterWorld.exe");
    if (!base) return false;

    uint8_t* addr = (uint8_t*)(base + 0x1D3A2D0);
    uint8_t* hookAddr = (uint8_t*)(base + 0x1B670CD);

    void* newmem = AllocNear((void*)(((uintptr_t)addr + (uintptr_t)hookAddr) / 2), 0x1000);
    if (!newmem) return false;

    Block* block = (Block*)((uintptr_t)newmem + 0x80);
    block->savedDl = 0;

    unsigned char code1[24] =
    {
        0x44, 0x88, 0x05, 0, 0, 0, 0,
        0x48, 0x89, 0x0D, 0, 0, 0, 0,
        0x48, 0x8D, 0x6C, 0x24, 0x80,
        0xE9, 0, 0, 0, 0
    };

    {
        uint8_t* p = (uint8_t*)newmem;

        // mov byte ptr [rip+disp32], dl
        {
            uint8_t* instr = p + 0;
            uintptr_t nextRip = (uintptr_t)instr + 7;
            int32_t disp = (int32_t)((uintptr_t)&block->savedDl - nextRip);
            std::memcpy(&code1[3], &disp, 4);
        }
        // mov [rip+disp32], rcx
        {
            uint8_t* instr = p + 7;
            uintptr_t nextRip = (uintptr_t)instr + 7;
            uintptr_t target = (uintptr_t)block + 1;
            int32_t disp = (int32_t)(target - nextRip);
            std::memcpy(&code1[10], &disp, 4);
        }

        // jmp addr+5
        {
            uint8_t* instr = p + 19;
            uintptr_t target = (uintptr_t)addr + 5;
            int32_t rel = (int32_t)(target - ((uintptr_t)instr + 5));
            std::memcpy(&code1[20], &rel, 4);
        }
    }

    if (!WriteMemory((uint8_t*)newmem + 0x00, code1, sizeof(code1)))
    {
        VirtualFree(newmem, 0, MEM_RELEASE);
        return false;
    }

    // --------------------------------
    // 2つ目のコード
    // --------------------------------
    unsigned char code2[] =
    {
        0x51,
        0x52,
        0x48, 0x83, 0xEC, 0x20,
        0x48, 0xC7, 0x43, 0x38, 0x01, 0x00, 0x00, 0x00,
        0x48, 0x8B, 0x0D, 0x00, 0x00, 0x00, 0x00,
        0x48, 0x85, 0xC9,
        0x0F, 0x84, 0x0D, 0x00, 0x00, 0x00,
        0x48, 0x0F, 0xB6, 0x15, 0x00, 0x00, 0x00, 0x00,
        0xE8, 0x00, 0x00, 0x00, 0x00,
        0x48, 0x83, 0xC4, 0x20,
        0x5A,
        0x59,
        0xE9, 0x00, 0x00, 0x00, 0x00,
    };

    {
        uint8_t* codeBase = (uint8_t*)newmem + 0x18;

        // mov rcx,[rip+disp32]
        // 48 8B 0D xx xx xx xx
        {
            uint8_t* instr = codeBase + 14;
            uintptr_t nextRip = (uintptr_t)instr + 7;
            uintptr_t target = (uintptr_t)block + 1;
            int32_t disp = (int32_t)(target - nextRip);
            std::memcpy(&code2[17], &disp, 4);
        }

        // movzx rdx,byte ptr [rip+disp32]
        // 48 0F B6 15 xx xx xx xx
        {
            uint8_t* instr = codeBase + 30;
            uintptr_t nextRip = (uintptr_t)instr + 8;
            uintptr_t target = (uintptr_t)&block->savedDl;
            int32_t disp = (int32_t)(target - nextRip);
            std::memcpy(&code2[34], &disp, 4);
        }

        // call base+1D38110
        {
            uint8_t* instr = codeBase + 38;
            uintptr_t target = base + 0x1D38110;
            int32_t rel = (int32_t)(target - ((uintptr_t)instr + 5));
            std::memcpy(&code2[39], &rel, 4);
        }
        // jmp hookAddr+8
        {
            uint8_t* instr = codeBase + 49;
            uintptr_t target = (uintptr_t)hookAddr + 8;
            int32_t rel = (int32_t)(target - ((uintptr_t)instr + 5));
            std::memcpy(&code2[50], &rel, 4);
        }
    }

    if (!WriteMemory((uint8_t*)newmem + 0x18, code2, sizeof(code2)))
    {
        VirtualFree(newmem, 0, MEM_RELEASE);
        return false;
    }

    // --------------------------------
    // hook1
    // --------------------------------
    {
        uint8_t jmp1[5] = { 0xE9, 0, 0, 0, 0 };
        int32_t rel = (int32_t)(((uintptr_t)newmem + 0x00) - ((uintptr_t)addr + 5));
        std::memcpy(&jmp1[1], &rel, 4);

        if (!WriteMemory(addr, jmp1, sizeof(jmp1)))
        {
            VirtualFree(newmem, 0, MEM_RELEASE);
            return false;
        }
    }

    // --------------------------------
    // hook2
    // --------------------------------
    {
        uint8_t jmp2[8] = { 0xE9, 0, 0, 0, 0, 0x90, 0x90, 0x90 };
        int32_t rel = (int32_t)(((uintptr_t)newmem + 0x18) - ((uintptr_t)hookAddr + 5));
        std::memcpy(&jmp2[1], &rel, 4);

        if (!WriteMemory(hookAddr, jmp2, sizeof(jmp2)))
        {
            VirtualFree(newmem, 0, MEM_RELEASE);
            return false;
        }
    }

    return true;
}

static DWORD WINAPI MainThread(LPVOID)
{
    Sleep(5000);
    Patch();
    return 0;
}

BOOL APIENTRY DllMain(HMODULE hModule, DWORD reason, LPVOID)
{
    if (reason == DLL_PROCESS_ATTACH)
    {
        DisableThreadLibraryCalls(hModule);

        HANDLE hThread = CreateThread(nullptr, 0, MainThread, nullptr, 0, nullptr);
        if (hThread) CloseHandle(hThread);
    }
    return TRUE;
}