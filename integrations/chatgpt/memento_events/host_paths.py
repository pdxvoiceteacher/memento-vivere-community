"""OS-user custody admission, not an installer or an ACL repair tool.

POSIX keeps the original mode/owner policy. Windows reuses the maintained
Triadic SID, descriptor, no-reparse handle and inherited-input readers. It
never writes a DACL, changes ownership, elevates or treats mode bits as ACLs.
The host retains admitted Windows directory identities until owned work stops.
"""
from contextlib import contextmanager
import os
from pathlib import Path, PureWindowsPath
import stat
import time


def _posix_directory(path):
    path = Path(path).absolute()
    if any(p.is_symlink() for p in (path, *path.parents)):
        raise ValueError('ORDINARY_PRIVATE_STATE_DIRECTORY_REQUIRED')
    path.mkdir(mode=0o700, parents=False, exist_ok=True)
    info = path.stat()
    if (not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or
            stat.S_IMODE(info.st_mode) & 0o077):
        raise ValueError('POSIX_OWNER_PRIVATE_0700_DIRECTORY_REQUIRED')
    return path


class _WindowsPaths:
    def __init__(self):
        from triadicbrain.assurance import windows_security as security
        self.security, self.retained = security, []
        self.closed = False
        end = time.monotonic() + 10
        token = security.query_current_token(deadline=end)
        # TokenOwner also checks that the caller is not impersonating a thread
        # token. Ordinary-user execution is intentional, never UAC escalation.
        owner = security.query_current_token_owner(deadline=end)
        if token.elevated or owner != token.sid:
            raise PermissionError('WINDOWS_UNELEVATED_CURRENT_USER_REQUIRED')
        self.sid = token.sid

    def _retain_directory(self, path, *, deadline):
        spelling = self.security._local_path(str(path))
        pure = PureWindowsPath(spelling)
        if len(pure.parts) > 64:
            raise PermissionError('WINDOWS_PRIVATE_PATH_DEPTH_BOUND')
        self.security.require_fixed_drive(pure.anchor, deadline=deadline)
        # OPEN_REPARSE_POINT is final-component-only. Establish each component
        # before accessing the next, so an intermediate junction is not followed
        # even temporarily. Do not block unrelated child writes in namespaces;
        # every retained identity still excludes DELETE sharing.
        held = None
        for component in (*reversed(pure.parents), pure):
            name = str(component)
            held = next((h for h in self.retained if h.path.casefold() == name.casefold()), None)
            if held is None:
                held = self.security.open_owned_directory(name, deadline=deadline,
                    share_child_writes=True)
                self.retained.append(held)
        self.security.retain_operator_input_ancestry(held, self.sid, self.retained,
            deadline=deadline, share_child_writes=True)
        return held

    def _private(self, held, *, deadline):
        observed = self.security.read_namespace_directory_dacl(held.pointer,
            deadline=deadline, include_inherit_only=True)
        permitted = {self.sid, 'S-1-5-18', 'S-1-5-32-544'}
        # Include inherit-only entries: otherwise a private directory could
        # create a world-readable SQLite DB, WAL or SHM on the next write.
        if (observed['owner_sid'] not in permitted or
                any(sid not in permitted and mask for sid, mask in observed['grants'])):
            raise PermissionError('WINDOWS_CURRENT_USER_PRIVATE_ACL_REQUIRED')
        if held.directory and not any(
                sid == self.sid and flags & 3 == 3 and not flags & 12 and
                (mask & 0x1F01FF == 0x1F01FF or mask & 0x10000000)
                for sid, mask, flags in observed['inheritance']):
            # Without a propagating OI|CI allow entry, new children may fall
            # back to an unobserved token default DACL. A private parent alone
            # is not enough. Do not try to repair the user's permissions.
            raise PermissionError('WINDOWS_PRIVATE_CHILD_INHERITANCE_REQUIRED')

    def directory(self, path):
        if self.closed:
            raise PermissionError('PRIVATE_STATE_BOUNDARY_CLOSED')
        path = Path(path).absolute()
        end = time.monotonic() + 10
        parent = self._retain_directory(path.parent, deadline=end)
        self._private(parent, deadline=end)
        # Empty creation inherits the already-admitted private parent. Do not
        # use chmod(0700): on Windows that is not an ACL privacy operation.
        try:
            os.mkdir(path)
        except FileExistsError:
            pass  # Native no-reparse opener below, never Path.is_dir().
        held = self._retain_directory(path, deadline=end)
        self._private(held, deadline=end)
        return path

    def validate_existing_tree(self, root):
        """Bounded app-state inspection before SQLite opens any existing file.

        Existing explicit child ACLs, links and reparse points are not adopted
        merely because their enclosing directory was private. No sibling or
        ancestor children are enumerated. Same-user/admin mutation is outside
        this single-user boundary, as it is for the existing local editor.
        """
        end = time.monotonic() + 10
        pending, count = [(Path(root), 0)], 0
        while pending:
            path, depth = pending.pop()
            count += 1
            if count > 256 or depth > 8:
                raise PermissionError('WINDOWS_APP_STATE_TREE_BOUND')
            self._private(self._retain_directory(path, deadline=end), deadline=end)
            for child in path.iterdir():
                count += 1
                if count > 256:
                    raise PermissionError('WINDOWS_APP_STATE_TREE_BOUND')
                # lstat does not follow a junction/symlink to choose a branch.
                # The subsequent native handle remains the deciding identity.
                info = child.lstat()
                if (stat.S_ISLNK(info.st_mode) or
                        getattr(info, 'st_file_attributes', 0) & 0x400):
                    raise PermissionError('WINDOWS_APP_STATE_REPARSE_REJECTED')
                if stat.S_ISDIR(info.st_mode):
                    pending.append((child, depth + 1))
                else:
                    held = self.security.open_owned_file(str(child), deadline=end)
                    try:
                        self._private(held, deadline=end)
                    finally:
                        held.close(deadline=time.monotonic() + 5)

    def close(self):
        if self.closed:
            return
        end, failures = time.monotonic() + 5, []
        for held in reversed(self.retained):
            try:
                held.close(deadline=end)
            except BaseException:
                failures.append('WINDOWS_PRIVATE_HANDLE_CLOSE_UNKNOWN')
        if failures:
            # Keep the owners for diagnosis. A failed native close cannot be
            # relabeled CLOSED or safely replayed by a replacement lifecycle.
            raise RuntimeError('WINDOWS_PRIVATE_STATE_CLEANUP_UNRESOLVED')
        self.closed = True


class PrivateState:
    def __init__(self):
        if os.name not in ('posix', 'nt'):
            raise PermissionError('SUPPORTED_HOST_PLATFORM_REQUIRED')
        self.windows = _WindowsPaths() if os.name == 'nt' else None

    def directory(self, path):
        return self.windows.directory(path) if self.windows else _posix_directory(path)

    def validate_existing_tree(self, root):
        if self.windows:
            self.windows.validate_existing_tree(root)

    def close(self):
        if self.windows:
            self.windows.close()


@contextmanager
def _windows_configuration(path):
    owner = _WindowsPaths()
    try:
        end = time.monotonic() + 10
        owner._retain_directory(path.parent, deadline=end)
        held = owner.security.open_owned_file(str(path), deadline=end)
        owner.retained.append(held)
        owner.security.retain_operator_input_ancestry(held, owner.sid, owner.retained,
            deadline=end)
        # The retained native handle excludes writes and replacement while
        # this normal read opens the same final path. Configuration is public:
        # other readers are allowed, other writers/owners are not.
        with path.open('rb') as stream:
            yield stream
    finally:
        owner.close()


def read_configuration_file(path):
    path = Path(path).absolute()
    if os.name == 'nt':
        with _windows_configuration(path) as stream:
            return stream.read(65537)
    if os.name != 'posix':
        raise PermissionError('SUPPORTED_HOST_PLATFORM_REQUIRED')
    if any(p.is_symlink() for p in (path, *path.parents)):
        raise ValueError('ORDINARY_TRUSTED_CONFIG_FILE_REQUIRED')
    descriptor = os.open(path, os.O_RDONLY | getattr(os, 'O_NOFOLLOW', 0))
    with os.fdopen(descriptor, 'rb') as stream:
        mode = os.fstat(stream.fileno())
        if (not stat.S_ISREG(mode.st_mode) or mode.st_uid != os.getuid() or
                stat.S_IMODE(mode.st_mode) & 0o022):
            raise ValueError('OWNER_CONTROLLED_POSIX_CONFIG_REQUIRED')
        return stream.read(65537)
