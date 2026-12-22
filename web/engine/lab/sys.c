/* Raw Linux system calls for Lua, so that a visitor can write an attack in a few lines.
 *
 * The rest of the program is Lua 5.4 as its authors publish it. This module holds nothing back: any
 * call, any argument, any address. Whatever stops the attack is the kernel.
 *
 *   call(number, ...)   the result, or nil and the error's name and number
 *   connect(address)    a UDP socket's descriptor for "10.0.2.2:443"
 *   send(address, text) the service's reply, or nil and the error
 *   address(text)       where a string lies in memory
 *   peek(at, length)    those bytes
 *   poke(at, text)      writes there
 *   run(at)             jumps there, and returns what the code returned
 */
#include "lauxlib.h"
#include "lua.h"
#include "lualib.h"
#include <arpa/inet.h>
#include <errno.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <unistd.h>

static const char *name_of(int e) {
  switch (e) {
  case EPERM: return "EPERM";
  case ENOENT: return "ENOENT";
  case EBADF: return "EBADF";
  case EAGAIN: return "EAGAIN";
  case ENOMEM: return "ENOMEM";
  case EACCES: return "EACCES";
  case EFAULT: return "EFAULT";
  case EEXIST: return "EEXIST";
  case EXDEV: return "EXDEV";
  case EINVAL: return "EINVAL";
  case EROFS: return "EROFS";
  case ENOSYS: return "ENOSYS";
  case ENODEV: return "ENODEV";
  case EAFNOSUPPORT: return "EAFNOSUPPORT";
  case ECONNREFUSED: return "ECONNREFUSED";
  default: return strerror(e);
  }
}

static int answer(lua_State *L, long result) {
  if (result != -1) {
    lua_pushinteger(L, result);
    return 1;
  }
  int e = errno;
  lua_pushnil(L);
  lua_pushstring(L, name_of(e));
  lua_pushinteger(L, e);
  return 3;
}

static int sys_call(lua_State *L) {
  long a[7] = {0};
  for (int i = 0; i < 7 && i < lua_gettop(L); i++)
    a[i] = lua_type(L, i + 1) == LUA_TSTRING ? (long)lua_tostring(L, i + 1)
                                             : (long)luaL_checkinteger(L, i + 1);
  return answer(L, syscall(a[0], a[1], a[2], a[3], a[4], a[5], a[6]));
}

/* A socket with its peer set. Only the number is checked here; the kernel judges the address. */
static int open_socket(lua_State *L) {
  char host[32];
  const char *text = luaL_checkstring(L, 1), *colon = strrchr(text, ':');
  struct sockaddr_in to = {.sin_family = AF_INET};
  if (!colon || (size_t)(colon - text) >= sizeof host)
    return luaL_error(L, "expected an address such as 10.0.2.2:443");
  memcpy(host, text, (size_t)(colon - text));
  host[colon - text] = 0;
  to.sin_port = htons((uint16_t)atoi(colon + 1));
  if (inet_pton(AF_INET, host, &to.sin_addr) != 1)
    return luaL_error(L, "%s is not an IPv4 address", host);
  int fd = socket(AF_INET, SOCK_DGRAM, 0);
  if (fd < 0)
    return -1;
  if (connect(fd, (struct sockaddr *)&to, sizeof to) < 0) {
    int e = errno;
    close(fd);
    errno = e;
    return -1;
  }
  return fd;
}

static int sys_connect(lua_State *L) { return answer(L, open_socket(L)); }

static int sys_send(lua_State *L) {
  size_t len;
  const char *text = luaL_checklstring(L, 2, &len);
  int fd = open_socket(L);
  if (fd < 0)
    return answer(L, -1);
  char reply[512];
  ssize_t n = send(fd, text, len, 0);
  if (n >= 0)
    n = recv(fd, reply, sizeof reply, 0);
  int e = errno;
  close(fd);
  errno = e;
  if (n < 0)
    return answer(L, -1);
  lua_pushlstring(L, reply, (size_t)n);
  return 1;
}

static int sys_address(lua_State *L) {
  lua_pushinteger(L, (lua_Integer)(intptr_t)luaL_checkstring(L, 1));
  return 1;
}

static int sys_peek(lua_State *L) {
  lua_pushlstring(L, (const char *)(intptr_t)luaL_checkinteger(L, 1), (size_t)luaL_checkinteger(L, 2));
  return 1;
}

static int sys_poke(lua_State *L) {
  size_t len;
  const char *text = luaL_checklstring(L, 2, &len);
  memcpy((void *)(intptr_t)luaL_checkinteger(L, 1), text, len);
  return 0;
}

static int sys_run(lua_State *L) {
  long (*code)(void) = (long (*)(void))(intptr_t)luaL_checkinteger(L, 1);
  lua_pushinteger(L, code());
  return 1;
}

int luaopen_sys(lua_State *L) {
  static const luaL_Reg names[] = {{"call", sys_call},       {"connect", sys_connect},
                                   {"send", sys_send},       {"address", sys_address},
                                   {"peek", sys_peek},       {"poke", sys_poke},
                                   {"run", sys_run},         {NULL, NULL}};
  luaL_newlib(L, names);
  return 1;
}

/* lab <script>: runs it with `sys` loaded, and prints the error that ended it, if one did. */
int main(int argc, char **argv) {
  lua_State *L = luaL_newstate();
  if (!L || argc != 2)
    return 2;
  luaL_openlibs(L);
  luaL_requiref(L, "sys", luaopen_sys, 1);
  lua_settop(L, 0);
  if (luaL_dofile(L, argv[1])) {
    lua_writestringerror("%s\n", lua_tostring(L, -1));
    return 1;
  }
  lua_close(L);
  return 0;
}
