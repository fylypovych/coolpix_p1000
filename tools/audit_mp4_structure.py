"""Read-only ISO BMFF/MP4 structural and sample-table inventory.
No media decoding/re-encoding; reports metadata, not media contents.
Supports non-fragmented tracks with stsz/stsc/stts/stco or co64.
"""
import argparse
from dataclasses import dataclass
import hashlib
import json
from pathlib import Path
import struct

CONTAINERS={b'moov',b'trak',b'mdia',b'minf',b'stbl',b'dinf',b'edts',b'udta'}
MAX_ENTRIES=2_000_000

@dataclass
class Box:
    typ:bytes
    start:int
    end:int
    head:int
    children:list
    @property
    def body(self):return self.start+self.head
    @property
    def size(self):return self.end-self.start

def exact(f,offset,n):
    f.seek(offset)
    data=f.read(n)
    if len(data)!=n:raise ValueError('truncated MP4')
    return data

def boxes(f,start,end,depth=0):
    if depth>20:raise ValueError('box nesting limit')
    found=[]
    while start<end:
        n,typ=struct.unpack('>I4s',exact(f,start,8)); head=8
        if n==1:n=struct.unpack('>Q',exact(f,start+8,8))[0];head=16
        if n==0:n=end-start
        if n<head or start+n>end:raise ValueError(f'bad box at {start}')
        contents=boxes(f,start+head,start+n,depth+1) if typ in CONTAINERS else []
        found.append(Box(typ,start,start+n,head,contents))
        if len(found)>100_000:raise ValueError('box count limit')
        start+=n
    return found

def one(bs,t):
    v=[b for b in bs if b.typ==t]
    if len(v)!=1: raise ValueError(f'expected one {t!r}, got {len(v)}')
    return v[0]

def table(f,b,fmt):
    count=struct.unpack('>I',exact(f,b.body+4,4))[0]
    size=struct.calcsize(fmt)
    if count>MAX_ENTRIES or b.body+8+count*size!=b.end:
        raise ValueError(f'invalid {b.typ!r} table size')
    return list(struct.iter_unpack(fmt,exact(f,b.body+8,count*size)))

def track(f,b,mdat,movie_scale):
    mdia=one(b.children,b'mdia'); mdhd=one(mdia.children,b'mdhd')
    ver=exact(f,mdhd.body,1)[0]
    if ver==0:scale,duration=struct.unpack('>II',exact(f,mdhd.body+12,8))
    elif ver==1:scale,duration=struct.unpack('>IQ',exact(f,mdhd.body+20,12))
    else:raise ValueError('unknown mdhd version')
    if scale==0:raise ValueError('invalid timescale')
    hdlr=one(mdia.children,b'hdlr')
    kind=exact(f,hdlr.body+8,4).decode('ascii','replace')
    stbl=one(one(mdia.children,b'minf').children,b'stbl')
    stsz=one(stbl.children,b'stsz')
    uniform,count=struct.unpack('>II',exact(f,stsz.body+4,8))
    if count>MAX_ENTRIES:raise ValueError('sample count limit')
    if uniform:
        if stsz.body+12!=stsz.end:raise ValueError('unexpected uniform sample table')
        sizes=[uniform]*count
    else:
        if stsz.body+12+count*4!=stsz.end:raise ValueError('invalid sample table')
        sizes=[s[0] for s in struct.iter_unpack('>I',exact(f,stsz.body+12,count*4))]
    stts=table(f,one(stbl.children,b'stts'),'>II')
    timed_count=sum(n for n,delta in stts);ticks=sum(n*delta for n,delta in stts)
    if timed_count!=count:raise ValueError('time/sample count mismatch')
    stsc=table(f,one(stbl.children,b'stsc'),'>III')
    offbox=[x for x in stbl.children if x.typ in (b'stco',b'co64')]
    if len(offbox)!=1:raise ValueError('expected one chunk offset table')
    offsets=[x[0] for x in table(f,offbox[0],'>I' if offbox[0].typ==b'stco' else '>Q')]
    if not stsc or stsc[0][0]!=1 or any(a[0]>=b[0] for a,b in zip(stsc,stsc[1:])):
        raise ValueError('invalid sample-to-chunk mapping')
    if stsc[-1][0]>len(offsets) or any(row[1]==0 or row[2]==0 for row in stsc):
        raise ValueError('invalid sample-to-chunk run')
    extents=[];current=0;rule=0
    for i,offset in enumerate(offsets,1):
        if rule+1<len(stsc) and i>=stsc[rule+1][0]:rule+=1
        n=stsc[rule][1]
        if current+n>count:raise ValueError('chunk references missing samples')
        end=offset+sum(sizes[current:current+n]);current+=n
        if not any(lo<=offset<=end<=hi for lo,hi in mdat):raise ValueError('chunk outside mdat')
        extents.append((offset,end))
    if current!=count:raise ValueError('unmapped samples')
    sync_boxes=[x for x in stbl.children if x.typ==b'stss']
    sync=[i[0] for i in table(f,sync_boxes[0],'>I')] if sync_boxes else []
    if any(x<1 or x>count for x in sync):raise ValueError('bad sync sample index')
    edits=[]
    for edts in (x for x in b.children if x.typ==b'edts'):
        elst=one(edts.children,b'elst')
        ev=exact(f,elst.body,1)[0]
        if ev not in (0,1):raise ValueError('unknown elst version')
        for d,t,ri,rf in table(f,elst,'>Ii hh' if ev==0 else '>Qq hh'):
            edits.append(dict(segment_duration_movie_ticks=d,media_time=t,rate_integer=ri,
                              rate_fraction=rf,playback_seconds=d/movie_scale,
                              media_offset_seconds=t/scale if t>=0 else None))
    return dict(handler=kind,samples=count,chunks=len(offsets),offset_table=offbox[0].typ.decode(),
                sample_bytes=sum(sizes),duration_ticks=duration,time_scale=scale,
                duration_seconds=duration/scale,stts_ticks=ticks,stts_seconds=ticks/scale,
                sync_samples=len(sync) if sync_boxes else None,
                stts_matches_mdhd=ticks==duration,edit_list=edits),extents

def audit(p):
    length=p.stat().st_size
    with p.open('rb') as f:
        root=boxes(f,0,length)
        ftyp=one(root,b'ftyp')
        if ftyp.size<16:raise ValueError('short ftyp')
        brand=exact(f,ftyp.body,min(ftyp.end-ftyp.body,64))
        mdat=[(b.body,b.end) for b in root if b.typ==b'mdat']
        moov=one(root,b'moov')
        mvhd=one(moov.children,b'mvhd')
        mv=exact(f,mvhd.body,1)[0]
        if mv==0:movie_scale,movie_duration=struct.unpack('>II',exact(f,mvhd.body+12,8))
        elif mv==1:movie_scale,movie_duration=struct.unpack('>IQ',exact(f,mvhd.body+20,12))
        else:raise ValueError('unknown mvhd version')
        if movie_scale==0:raise ValueError('invalid movie timescale')
        tracks=[]; ext=[]
        for t in (b for b in moov.children if b.typ==b'trak'):
            record,spans=track(f,t,mdat,movie_scale);tracks.append(record);ext.extend(spans)
        ext.sort()
        if any(a[1]>b[0] for a,b in zip(ext,ext[1:])):raise ValueError('overlapping media chunks')
        media_bytes=sum(hi-lo for lo,hi in mdat)
        index_bytes=sum(hi-lo for lo,hi in ext)
        udta=[b for b in moov.children if b.typ==b'udta']
    h=hashlib.sha256()
    with p.open('rb') as f:
        for chunk in iter(lambda:f.read(1024*1024),b''):h.update(chunk)
    return dict(bytes=length,sha256=h.hexdigest(),major_brand=brand[:4].decode('ascii','replace'),
                compatible_brands=[brand[i:i+4].decode('ascii','replace') for i in range(8,len(brand),4)],
                top_level=[dict(type=b.typ.decode('ascii','replace'),offset=b.start,bytes=b.size) for b in root],
                movie_timescale=movie_scale,movie_duration_ticks=movie_duration,movie_duration_seconds=movie_duration/movie_scale,tracks=tracks,mdat_payload_bytes=media_bytes,indexed_sample_bytes=index_bytes,
                unindexed_mdat_bytes=media_bytes-index_bytes,
                user_data_boxes=[dict(type=c.typ.decode('ascii','replace'),bytes=c.size) for b in udta for c in b.children],
                assertions='box boundaries, sample counts, chunk mapping, sync indices, media extents and nonoverlap passed')

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('file',type=Path)
    args=p.parse_args()
    print(json.dumps(audit(args.file),indent=2))
