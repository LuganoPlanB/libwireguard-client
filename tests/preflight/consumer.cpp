#include "smoke.h"

static_assert(__cplusplus >= 202002L, "C++20 is required");

int main()
{
    return wgc_preflight_smoke();
}
