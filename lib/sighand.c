/*
   cipelib - library routines common to CIPE (user-mode part) and PKCIPE

   Copyright 2000 Olaf Titz <olaf@bigred.inka.de>

   This program is free software; you can redistribute it and/or
   modify it under the terms of the GNU General Public License
   as published by the Free Software Foundation; either version
   2 of the License, or (at your option) any later version.
*/
/* $Id: sighand.c,v 1.1 2000/11/17 13:59:43 olaf Exp $ */

#include "cipelib.h"

sig_atomic_t gotsig=0;

void sighand(int s)
{
    gotsig=s;
}

