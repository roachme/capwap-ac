#ifndef CW_AC_CONFIG_H
#define CW_AC_CONFIG_H

#include <stdio.h>

typedef struct ac_cfg {
    int debug;
    int data_port;
    int ctrl_port;
    char ac_name[BUFSIZ];
} ac_cfg_t;

int ac_config_parse(ac_cfg_t *cfg);

#endif
