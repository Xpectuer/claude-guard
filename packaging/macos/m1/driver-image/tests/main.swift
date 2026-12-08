import Foundation

let hash = String(repeating:"ab",count:20)
func test(_ expected:String,pathrc:Int32=10,pathErr:Int32=0,ref:String?=nil,hashrc:Int32=0,
          hashErr:Int32=0,ino:UInt64=2,maprc:Int32=0,mapino:UInt64=2,replace:Bool=false) {
    var calls=0
    let r=probeImage(pid:123,expected:"/alias/driver",sha:"pin",cdhash:ref ?? hash,
        readPath:{ _ in (pathrc,pathErr,"/other/driver","2f") },
        readHash:{ _ in (hashrc,hashErr,hashrc==0 ? hash:nil) },
        readFile:{ path in calls += 1; return (1,replace && calls>2 ? 8 : (path=="/other/driver" ? ino:2),"pin") },
        checkMapping:{ _ in (maprc,0,1,mapino,44) })
    precondition(r["code"] as? String == expected, reportImage(r))
    precondition(r["csops_actual_length"] is NSNull)
    if pathrc <= 0 { precondition(r["path_errno"] as? Int32 == pathErr && r["csops_rc"] is NSNull) }
    if hashrc != 0 { precondition(r["csops_errno"] as? Int32 == hashErr) }
}
test("OK")
test("PROC_PIDPATH_FAILED",pathrc:0,pathErr:3)
test("IMAGE_PATH_MISMATCH",ino:9)
test("CSOPS_FAILED",hashrc:-1,hashErr:1)
test("CDHASH_LENGTH_MISMATCH",ref:"aabb")
test("REFERENCE_FORMAT",ref:"zz")
test("IMAGE_VNODE_UNAVAILABLE",maprc:-3)
test("IMAGE_VNODE_MISMATCH",mapino:99)
test("IMAGE_CHANGED",replace:true)
print("夹具覆盖不同路径同对象、路径对象不符、proc_pidpath/csops 独立失败、参考长度、映射不足与替换")
