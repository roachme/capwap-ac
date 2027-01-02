#ifndef CW_AC_CONFIG_H
#define CW_AC_CONFIG_H

#include <stdio.h>
#include <stdbool.h>
#include "../capwap-lib/include/capwap/capwap.h"

#define AC_CFG_INIT() (ac_cfg_t) {  \
    .debug = true,                  \
    .data_port = CW_CTRL_UDP_PORT,  \
    .ctrl_port = CW_DATA_UDP_PORT,  \
};

typedef struct ac_cfg {
    int debug;
    int data_port;
    int ctrl_port;
    char ac_name[BUFSIZ];
} ac_cfg_t;

int ac_config_parse(ac_cfg_t *cfg);

#endif
