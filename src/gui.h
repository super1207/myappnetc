#ifndef MYAPPNETC_GUI_H
#define MYAPPNETC_GUI_H

#include "util.h"
#include "manager.h"

/* Returns 0 on clean window-loop exit; -1 with err otherwise. */
int run_desktop(Manager *mgr, bool tray_start, char *err, size_t errlen);
void show_fatal_error(const char *title, const char *message);
void show_notice(const char *title, const char *message);

char *status_label_text(const char *status);      /* caller frees */
char *localize_desktop_error(const char *message); /* caller frees */
char *append_line_text(const char *text, const char *value); /* caller frees */

#endif
