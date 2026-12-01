"""Fixed, unprivileged file import helper. Never executes imported content."""
# This is passed as fixed source to /usr/bin/python3 -I -c in an owner-UID process.
CODE = r'''
import hashlib, os, stat, sys, tarfile, zipfile, shutil, tempfile, re, subprocess
from pathlib import PurePosixPath
MAX_BYTES = 4 << 30
MAX_ENTRIES = 50000
def need(ok):
    if not ok:
        raise ValueError("unsafe import or existing destination")
def directory(path, create):
    need(os.path.isabs(path))
    fd = os.open("/", os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    try:
        for part in path.split("/")[1:]:
            need(part not in ("", ".", ".."))
            if create:
                try: os.mkdir(part, 0o700, dir_fd=fd)
                except FileExistsError: pass
            new = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=fd)
            os.close(fd)
            fd = new
        need(os.fstat(fd).st_uid == os.geteuid())
        return fd
    except BaseException:
        os.close(fd)
        raise
def name_ok(name):
    return bool(re.fullmatch(r"[a-z0-9][a-z0-9._-]{0,63}(?:\.AppImage)?", name))
def copy_limited(src, dst, limit=MAX_BYTES):
    size=0
    h=hashlib.sha256()
    while True:
        block=src.read(1<<20)
        if not block: break
        size+=len(block)
        need(size<=limit)
        h.update(block); dst.write(block)
    return size,h.hexdigest()
def safe_parts(name):
    need(not name.startswith("/") and "\\" not in name)
    parts=PurePosixPath(name).parts
    need(parts and all(p not in ("..","",".","/") and len(p)<=255 for p in parts))
    return parts
def extract(archive, dest, kind):
    total=0
    seen=set()
    if kind=="zip":
        with zipfile.ZipFile(archive) as source:
            entries=source.infolist()
            need(len(entries)<=MAX_ENTRIES)
            for entry in entries:
                parts=safe_parts(entry.filename)
                need(parts not in seen); seen.add(parts)
                mode=entry.external_attr>>16
                need(stat.S_IFMT(mode) in (0,stat.S_IFREG,stat.S_IFDIR))
                path=os.path.join(dest,*parts)
                if entry.is_dir():
                    os.makedirs(path,mode=0o700,exist_ok=True);continue
                need(entry.file_size>=0 and total+entry.file_size<=MAX_BYTES)
                os.makedirs(os.path.dirname(path),mode=0o700,exist_ok=True)
                with source.open(entry) as src,open(path,"xb") as out:
                    size,_=copy_limited(src,out,entry.file_size)
                need(size==entry.file_size);total+=size
                os.chmod(path,0o700 if mode&0o111 else 0o600)
    else:
        with tarfile.open(fileobj=archive,mode="r:*") as source:
            for entry in source:
                if entry.name in (".","./") and entry.isdir():
                    continue
                parts=safe_parts(entry.name)
                need(parts not in seen and len(seen)<MAX_ENTRIES);seen.add(parts)
                need(entry.isfile() or entry.isdir())
                path=os.path.join(dest,*parts)
                if entry.isdir():
                    os.makedirs(path,mode=0o700,exist_ok=True);continue
                need(entry.size>=0 and total+entry.size<=MAX_BYTES)
                os.makedirs(os.path.dirname(path),mode=0o700,exist_ok=True)
                with source.extractfile(entry) as src,open(path,"xb") as out:
                    size,_=copy_limited(src,out,entry.size)
                need(size==entry.size);total+=size
                os.chmod(path,0o700 if entry.mode&0o111 else 0o600)
def main():
    action,folder,name,digest=sys.argv[1:5]
    need(name_ok(name) and re.fullmatch(r"[0-9a-f]{64}",digest))
    if action=="probe":
        try:
            fd=directory(folder,False)
        except FileNotFoundError:
            print("absent");return
        try:
            try:
                info=os.stat(name,dir_fd=fd,follow_symlinks=False)
            except FileNotFoundError:
                print("absent");return
            if stat.S_ISDIR(info.st_mode):
                print("directory_present");return
            if not stat.S_ISREG(info.st_mode) or info.st_uid!=os.geteuid() or info.st_nlink!=1 or info.st_size>MAX_BYTES:
                print("other_present");return
            item=os.open(name,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK,dir_fd=fd)
            with os.fdopen(item,"rb") as src:
                before=os.fstat(src.fileno())
                need(stat.S_ISREG(before.st_mode) and before.st_size<=MAX_BYTES)
                with open(os.devnull,"wb") as sink:
                    _,actual=copy_limited(src,sink)
                after=os.fstat(src.fileno())
            current=os.stat(name,dir_fd=fd,follow_symlinks=False)
            signature=lambda x:(x.st_dev,x.st_ino,x.st_size,x.st_mtime_ns,x.st_ctime_ns)
            need(signature(info)==signature(before)==signature(after)==signature(current))
            print("exact_file_present" if actual==digest else "different_file_present")
        finally:
            os.close(fd)
        return
    fd=directory(folder,action!="remove")
    try:
        if action=="file":
            temp=".stynpilot-"+os.urandom(12).hex()
            outfd=os.open(temp,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o700,dir_fd=fd)
            try:
                with os.fdopen(outfd,"wb") as out:
                    _,actual=copy_limited(sys.stdin.buffer,out)
                    need(actual==digest)
                    out.flush();os.fsync(out.fileno())
                # Atomic no-clobber publication. Existing files and links are never overwritten.
                os.link(temp,name,src_dir_fd=fd,dst_dir_fd=fd,follow_symlinks=False)
            finally:
                os.unlink(temp,dir_fd=fd)
        elif action=="remove":
            info=os.stat(name,dir_fd=fd,follow_symlinks=False)
            need(stat.S_ISREG(info.st_mode) and info.st_uid==os.geteuid() and info.st_nlink==1)
            item=os.open(name,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK,dir_fd=fd)
            with os.fdopen(item,"rb") as src:
                need(hashlib.file_digest(src,"sha256").hexdigest()==digest)
                checked=os.fstat(src.fileno())
            current=os.stat(name,dir_fd=fd,follow_symlinks=False)
            need((current.st_dev,current.st_ino,current.st_size,current.st_mtime_ns)==(checked.st_dev,checked.st_ino,checked.st_size,checked.st_mtime_ns))
            os.unlink(name,dir_fd=fd)
        elif action in ("tar","zip","deb"):
            # Extract into a new exclusive directory. Never merge with existing user folders.
            os.mkdir(name,0o700,dir_fd=fd)
            destfd=os.open(name,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW,dir_fd=fd)
            try:
                # The private directory is pinned by descriptor; no symlink/archive link extraction.
                dest="/proc/self/fd/"+str(destfd)
                with tempfile.TemporaryFile() as archive:
                    _,actual=copy_limited(sys.stdin.buffer,archive)
                    need(actual==digest)
                    archive.seek(0)
                    if action=="deb":
                        # Read package data only, with the distro parser running as the ordinary user.
                        # No dpkg installation, triggers, dependency changes, or maintainer scripts.
                        with tempfile.TemporaryFile() as unpacked:
                            proc=subprocess.Popen(["/usr/bin/dpkg-deb","--fsys-tarfile","-"],stdin=archive,
                                                  stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,
                                                  env={"PATH":"/usr/bin:/bin","LC_ALL":"C"})
                            try:
                                copy_limited(proc.stdout,unpacked)
                                need(proc.wait(timeout=120)==0)
                            finally:
                                proc.stdout.close()
                                if proc.poll() is None:
                                    proc.kill();proc.wait()
                            unpacked.seek(0)
                            extract(unpacked,dest,"tar")
                    else:
                        extract(archive,dest,action)
            finally:
                os.close(destfd)
            # No recursive automatic undo: user data may later be stored here.
        else:
            raise ValueError("unsupported import")
    finally:
        os.close(fd)
try:
    main()
except (OSError,ValueError,tarfile.TarError,zipfile.BadZipFile,EOFError) as error:
    print("Import stopped: "+type(error).__name__,file=sys.stderr)
    sys.exit(1)
'''
