# Technical background

In order to understand parts of the code, some background information and
terminology is introduced here. This is all derived from the SQLite
documentation and source code.

## WAL file

A WAL file consists of a header followed by zero or more "frames". Each
frame records the revised content of a single page from the database file.
All changes to the database are recorded by writing frames into the WAL.
Transactions commit when a frame is written that contains a commit marker
(i.e. a non-zero dbsize field). A single WAL can and usually records multiple
transactions.

To read a page from the database (call it page number P), a reader first
checks the WAL to see if it contains page P. If so, then the last valid
instance of page P that is followed by a commit frame or is a commit frame
itself becomes the value read. If the WAL contains no copies of page P that
are valid and which are a commit frame or are followed by a commit frame,
then page P is read from the database file.

A frame is considered valid if 2 conditions are met:
1) the salt-1 and salt-2 values in the frame header match the salt values in
the WAL-header.
2) the checksum values in the frame-header exactly match the checksum
computed over the WAL header and the contents of the pages (without the
checksum bytes) of each frame up to and including the current frame.

SQLite uses the concept of mxFrame to indicate the frame number of the last
valid commit frame. Valid frames after the mxFrame are part of an uncommitted
transaction. If the .shm file (which holds the mxFrame field) is not present,
the mxFrame is determined by doing a single pass over the WAL, from beginning
to end. The checksums are verified on each frame of the WAL as it is read.
The scan stops at the end of the file or at the first invalid checksum. The
mxFrame field is set to the index of the last valid commit frame in WAL.

Periodically, the content of the WAL is transferred back into the database
file in an operation called a "checkpoint". This operation *does not* clear
up any frames, subsequent updates will continue to be written at the current
write marker after the frames that have already been backfilled. A field in
the .shm file (nBackfill) records how many frame have already been backfilled
into the main database file. When nBackfill equals mxFrame, that means that
the WAL content has been completely written back into the database and it is
ok to reset the WAL if there are no locks held.

A single WAL file can be reused multiple times after a reset. In other words,
the WAL can fill up with frames that are backfilled into the main database
and then new frames can (partially) overwrite the old ones. A WAL always
grows from beginning toward the end.

From this page: https://sqlite.org/fileformat2.htmlwalformat we learn that
"after a complete checkpoint, if no other connections are in transactions
that use the WAL, then subsequent write transactions can overwrite the WAL
file from the beginning. This is called 'resetting the WAL'. At the start of
the first new write transaction, the WAL header salt-1 value is incremented
and the salt-2 value is randomized. These changes to the salts invalidate
old frames in the WAL that have already been checkpointed but not yet
overwritten, and prevent them from being checkpointed again."

In xsqlite We define a WAL-generation as a group of frames that share the
same (salt1, salt2) values. The generation with the same (salt1, salt2)
values as stored in the WAL-header are part of the current consistent
database state (if their checksum is also correct). The last version of each
page in this set of frames (up to and including mxFrame) in combination with
the other pages in the main database file form the most up to date consistent
database view.

To illustrate the different types of frames, consider the next diagram.

+----------------------------+
| header, salt1=A, salt2=B   |
+----------------------------+
| frame 1, salt1=A, salt2=B  | <- generation 0 start
| page 1, dbsize=0           |
+----------------------------+
| frame 2, salt1=A, salt2=B  |
| page 2, dbsize=0           |
+----------------------------+
| frame 3, salt1=A, salt2=B  |
| page 3, dbsize=0           |
+----------------------------+
| frame 4, salt1=A, salt2=B  | <- commit frame
| page 2, dbsize=X           |    end snapshot 0
+----------------------------+
| frame 5, salt1=A, salt2=B  |
| page 3, dbsize=0           |
+----------------------------+
| frame 6, salt1=A, salt2=B  | <- commit frame (mxFrame)
| page 4, dbsize=Y           |    end snapshot 1
+----------------------------+
| frame 7, salt1=A, salt2=B  | <- uncommitted frame
| page 5, dbsize=0           |
+----------------------------+
| frame 8, salt1=A, salt2=B  | <- uncommitted frame
| page 1, dbsize=0           |
+----------------------------+
| frame 9, salt1=C, salt2=D  | <- remaining frames from
| page 2, dbsize=Z           |    earlier generation
+----------------------------+
| frame10, salt1=C, salt2=D  |
| page 3, dbsize=0           |
+----------------------------+

We can make the following observations:

1) Frames 1 through 8 are all part of generation 0 of the WAL-file
2) The last valid commit frame in generation 0 is frame 6, since frame 7 and
8 do not have a non-zero dbsize. We call this mxFrame
3) Frames 7 and 8 contain changes to the database that have not yet been
committed.
4) Frames 9 and 10 are left over from a previous generation (salt1 will be
lower than the salt1 of generation 0 frames)

From this we learn that we can use frames 1 through 6 to obtain the last
current consistent database view. Note that some of the frames may already
have been backfilled into the database by a checkpoint operation. This will
always be at a commit frame boundary. In above example, it may be the case
that frames 1 through 4 are already present in the database. However, these
will be the same as in the WAL, so there is no harm in using the WAL versions
in this case.


