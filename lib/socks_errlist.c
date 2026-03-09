/*
   cipelib - library routines common to CIPE (user-mode part) and PKCIPE

   Copyright 2000 Olaf Titz <olaf@bigred.inka.de>

   This program is free software; you can redistribute it and/or
   modify it under the terms of the GNU General Public License
   as published by the Free Software Foundation; either version
   2 of the License, or (at your option) any later version.
*/
/* $Id: socks_errlist.c,v 1.1 2000/11/20 22:23:57 olaf Exp $ */

#include "cipelib.h"

const char * const socks_errlist[] = {
    "Succeeded",
    "Server failure",
    "Connection not allowed",
    "Network unreachable",
    "Host unreachable",
    "Connection refused",
    "TTL expired",
    "Command not supported",
    "Address type not supported"
};
