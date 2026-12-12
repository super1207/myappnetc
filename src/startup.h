#pragma once
#include "util.h"

/* NULL desired queries the current user's logon task. */
HRESULT startup_task(const bool *desired, bool *enabled);
