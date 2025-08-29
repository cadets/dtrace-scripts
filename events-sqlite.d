#!/usr/sbin/dtrace -s

/*
 * This script uses the following schema:
 *
 * HostID TEXT, SPAN INTEGER, PID INTEGER, PPID INTEGER, Program TEXT,  \\
 * Event_Type TEXT, Event TEXT,  Object_Type TEXT, Object TEXT, timestamp INTEGER
 *
 */
#pragma D option quiet
#pragma D option switchrate=10hz
#pragma D option dynvarsize=16m
#pragma D option bufsize=16m
#pragma D option strsize=1024

/* If AF_INET and AF_INET6 are "Unknown" to DTrace, replace with numbers: */
inline int af_inet = 2 /*AF_INET*/;
inline int af_inet6 = 28 /*AF_INET6*/;

BEGIN {
	span = 0;
	hostid = 0;
}

syscall::open:entry
/pid != $pid/
{
    self->file_name_open = copyinstr(arg0);
    self->flags_open = arg1;
}

syscall::open:return
/pid != $pid && arg0 >= 0/
{
	printf("INSERT INTO spans VALUES (%d, %d, %d, %d, '%s', '%s', '%s:%s:%s:%s', 'None', 'None', %d);\n",
	    hostid, span, pid, ppid, execname, probeprov, probeprov, probemod, probefunc, probename, walltimestamp);
}

syscall::openat:entry
/pid != $pid/
{
    self->file_name_openat = copyinstr(arg1);
    self->flags_openat = arg2;
}

syscall::openat:return
/pid != $pid && arg0 != -1/
{
	printf("INSERT INTO spans VALUES (%d, %d, %d, %d, '%s', '%s', '%s:%s:%s:%s', 'None', 'None', %d);\n",
	    hostid, span, pid, ppid, execname, probeprov, probeprov, probemod, probefunc, probename, walltimestamp);
}

syscall::close:entry
/pid != $pid/
{
	printf("INSERT INTO spans VALUES (%d, %d, %d, %d, '%s', '%s', '%s:%s:%s:%s', 'None', 'None', %d);\n",
	    hostid, span, pid, ppid, execname, probeprov, probeprov, probemod, probefunc, probename, walltimestamp);
}

syscall::dup*:entry
/pid != $pid/
{
    self->file_desc_dup = arg0;
}

syscall::dup*:return
/pid != $pid/
{
	printf("INSERT INTO spans VALUES (%d, %d, %d, %d, '%s', '%s', '%s:%s:%s:%s', 'None', 'None', %d);\n",
	    hostid, span, pid, ppid, execname, probeprov, probeprov, probemod, probefunc, probename, walltimestamp);
}

syscall::mmap:entry
/arg4 != -1 && pid != $pid && execname != "sshd" && execname != "tmux" && execname != "moused"/
{
	printf("INSERT INTO spans VALUES (%d, %d, %d, %d, '%s', '%s', '%s:%s:%s:%s', 'None', 'None', %d);\n",
	    hostid, span, pid, ppid, execname, probeprov, probeprov, probemod, probefunc, probename, walltimestamp);
}

syscall::read:entry,syscall::write:entry,
syscall::pread:entry,syscall::pwrite:entry,
syscall::readv:entry,syscall::writev:entry,
syscall::preadv:entry,syscall::pwritev:entry
/pid != $pid && execname != "sshd" && execname != "tmux" && execname != "moused"/
{
	printf("INSERT INTO spans VALUES (%d, %d, %d, %d, '%s', '%s', '%s:%s:%s:%s', 'None', 'None', %d);\n",
	    hostid, span, pid, ppid, execname, probeprov, probeprov, probemod, probefunc, probename, walltimestamp);
}

syscall::execve:entry
/pid != $pid/
{
	printf("INSERT INTO spans VALUES (%d, %d, %d, %d, '%s', '%s', '%s:%s:%s:%s', 'None', 'None', %d);\n",
	    hostid, span, pid, ppid, execname, probeprov, probeprov, probemod, probefunc, probename, walltimestamp);
}

syscall::fork:return,syscall::rfork:return,syscall::vfork:return
/pid != $pid && arg0 != -1/
{
	printf("INSERT INTO spans VALUES (%d, %d, %d, %d, '%s', '%s', '%s:%s:%s:%s', 'None', 'None', %d);\n",
	    hostid, span, pid, ppid, execname, probeprov, probeprov, probemod, probefunc, probename, walltimestamp);
}

syscall::exit:entry
/pid != $pid/
{
	printf("INSERT INTO spans VALUES (%d, %d, %d, %d, '%s', '%s', '%s:%s:%s:%s', 'None', 'None', %d);\n",
	    hostid, span, pid, ppid, execname, probeprov, probeprov, probemod, probefunc, probename, walltimestamp);
}

syscall::connect*:entry
{
	/* assume this is sockaddr_in until we can examine family */
	this->s = (struct sockaddr_in *)copyin(arg1, sizeof (struct sockaddr));
	this->f = this->s->sin_family;
}

syscall::connect*:entry
/this->f == af_inet/
{
	self->family = this->f;
	self->port = ntohs(this->s->sin_port);
	self->address = inet_ntop(self->family, (void *)&this->s->sin_addr);
	self->start = timestamp;
}

syscall::connect*:entry
/this->f == af_inet6/
{
	/* refetch for sockaddr_in6 */
	this->s6 = (struct sockaddr_in6 *)copyin(arg1,
	    sizeof (struct sockaddr_in6));
	self->family = this->f;
	self->port = ntohs(this->s6->sin6_port);
	self->address = inet_ntoa6((in6_addr_t *)&this->s6->sin6_addr);
	self->start = timestamp;
}

syscall::connect*:return
/self->start/
{
	this->delta = (timestamp - self->start) / 1000;
	printf("INSERT INTO spans VALUES (%d, %d, %d, %d, '%s', '%s', '%s:%s:%s:%s', 'None', 'None', %d);\n",
	    hostid, span, pid, ppid, execname, probeprov, probeprov, probemod, probefunc, probename, walltimestamp);
	self->family = 0;
	self->address = 0;
	self->port = 0;
	self->start = 0;
}

syscall::accept*:entry
{
	self->sa = arg1;
	self->start = timestamp;
}

syscall::accept*:return
/self->sa/
{
	this->delta = (timestamp - self->start) / 1000;
	/* assume this is sockaddr_in until we can examine family */
	this->s = (struct sockaddr_in *)copyin(self->sa,
	    sizeof (struct sockaddr_in));
	this->f = this->s->sin_family;
}

syscall::accept*:return
/this->f == af_inet/
{
	this->port = ntohs(this->s->sin_port);
	this->address = inet_ntoa((in_addr_t *)&this->s->sin_addr);
	printf("INSERT INTO spans VALUES (%d, %d, %d, %d, '%s', '%s', '%s:%s:%s:%s', 'None', 'None', %d);\n",
	    hostid, span, pid, ppid, execname, probeprov, probeprov, probemod, probefunc, probename, walltimestamp);
}

syscall::accept*:return
/this->f == af_inet6/
{
	/* refetch for sockaddr_in6 */
	this->s6 = (struct sockaddr_in6 *)copyin(self->sa,
	    sizeof (struct sockaddr_in6));
	this->port = ntohs(this->s6->sin6_port);
	this->address = inet_ntoa6((in6_addr_t *)&this->s6->sin6_addr);
	printf("INSERT INTO spans VALUES (%d, %d, %d, %d, '%s', '%s', '%s:%s:%s:%s', 'None', 'None', %d);\n",
	    hostid, span, pid, ppid, execname, probeprov, probeprov, probemod, probefunc, probename, walltimestamp);
}

syscall::accept*:return
/self->start/
{
	self->sa = 0; self->start = 0;
}
