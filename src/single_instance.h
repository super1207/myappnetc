#ifndef MYAPPNETC_SINGLE_INSTANCE_H
#define MYAPPNETC_SINGLE_INSTANCE_H

#include "util.h"

uint64_t instance_path_hash(void);
bool acquire_single_instance(void);

void release_single_instance(void);

#endif
