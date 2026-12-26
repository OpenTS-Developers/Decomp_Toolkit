.386
.model flat
.data
public _ProbeData
_ProbeData dd 11223344h
.code
public _AsmProbe
extrn _CProbe:near
_AsmProbe proc near
 push offset _ProbeData
 call _CProbe
 add esp,4
 mov eax,dword ptr [_ProbeData]
 ret
_AsmProbe endp
end
