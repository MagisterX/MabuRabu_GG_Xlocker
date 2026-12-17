#pragma once

#define Xlocker_MAJOR 1
#define Xlocker_MINOR 5
#define Xlocker_BUILD 0
#define Xlocker_REV   0

#define _A2(a)     #a
#define  _A(a)  _A2(a)
#define _L2(w)  L ## w
#define  _L(w) _L2(w)

#if Xlocker_REV > 0
#define Xlocker_VERSION_STR_A    _A(Xlocker_MAJOR) "." _A(Xlocker_MINOR) "." _A(Xlocker_BUILD) "." _A(Xlocker_REV)
#else
#define Xlocker_VERSION_STR_A    _A(Xlocker_MAJOR) "." _A(Xlocker_MINOR) "." _A(Xlocker_BUILD)
#endif

#define Xlocker_VERSION_STR_W _L(Xlocker_VERSION_STR_A)

#define Xlocker_FILE_VERSION     Xlocker_MAJOR,Xlocker_MINOR,Xlocker_BUILD,Xlocker_REV
#define Xlocker_PRODUCT_VERSION  Xlocker_MAJOR,Xlocker_MINOR,Xlocker_BUILD,Xlocker_REV
