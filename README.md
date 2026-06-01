# decrypt bvipcam user.cfg

### trivia
* bvipcam / bvtech / BV Tech / BV Security cameras have telnet access enabled with default root password being `wabjtam` or `ilovebv`
* root password cannot be changed
* admin UI password is stored in encrypted file `/mnt/config/cfg/user.cfg` (8 bytes starting at offset `0x5C`)

### decypt.py
manual cli tool for decrypting hex-encoded byte string

### fetch_cfg.py
automated extraction and decyption of `/mnt/config/cfg/user.cfg` via telnet by ip range.

### extra
these cameras have proprietary protocol listening on `:6000`, with another hardcoded password.  
To authorize, connect via `telnet ipcam:6000`:
```
LOGIN BVT/1.0
cseq: 1
username: bvtech
password: 20140808
```
this will return temporary user id.

To get web ui users:
```
GET_PARAMETER BVT/1.0
userid: <USERID>
cmd: 47
cmdtype: 0
chn: 0
streamidx: 0
cseq: 3

```
