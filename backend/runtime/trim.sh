#!/bin/sh
# trim.sh <prefix>: takes out of an unpacked build of python-build-standalone what Honeybee never uses. The API
# image and the tests in CI both run on what is left, so that a test notices if a part is missing.
#
# With it go the libraries that only these parts are linked with. One of them has to go: Berkeley DB, behind
# _dbm, is under the Sleepycat licence, which wants the source of whatever uses it to be open as well. What stays
# is listed in python.cdx.json, and what goes in python.json ("left_out").
set -eu
cd "$1"
rm -r include share lib/pkgconfig lib/libpython* lib/libncurses* lib/libtcl* lib/tcl* lib/tk* lib/itcl* lib/thread*
rm bin/pip* bin/idle* bin/pydoc* bin/*-config
cd lib/python3.13
rm -r site-packages/pip* ensurepip idlelib tkinter turtledemo turtle.py pydoc_data ctypes/macholib
cd lib-dynload
rm _tkinter.* _curses* readline.* _dbm.* _xxtestfuzz.* xxsubtype.*
