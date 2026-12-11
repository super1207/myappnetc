#ifndef MYAPPNETC_SINGLE_INSTANCE_H
#define MYAPPNETC_SINGLE_INSTANCE_H

#include "util.h"

bool acquire_single_instance(void);
bool acquire_named_mutex(const char *name_utf8);
void release_single_instance(void);

#endif
