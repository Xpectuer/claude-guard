import Foundation
import Darwin
import CryptoKit

@_silgen_name("cg_image_path") private func kernelPath(_ pid:Int32,_ out:UnsafeMutablePointer<CChar>,_ cap:UInt32,_ err:UnsafeMutablePointer<Int32>)->Int32
@_silgen_name("cg_image_digest") private func kernelHash(_ pid:Int32,_ out:UnsafeMutablePointer<UInt8>,_ cap:UInt32,_ err:UnsafeMutablePointer<Int32>)->Int32
typealias Fields = [String:Any]
struct ImageStop:Error,CustomStringConvertible {
    let code:String
    let description:String
    init(_ code:String,_ text:String) { self.code=code; self.description=text }
}
func imageHex(_ bytes:some Sequence<UInt8>) -> String { bytes.map { String(format:"%02x",$0) }.joined() }
func pathAPI(_ pid:Int32)->(Int32,Int32,String?,String?) {
    var buf = [CChar](repeating:0,count:4096), err:Int32 = 0
    let rc = kernelPath(pid,&buf,UInt32(buf.count),&err)
    guard rc > 0, let end = buf.firstIndex(of:0) else { return (rc,err,nil,nil) }
    let bytes = buf[..<end].map { UInt8(bitPattern:$0) }
    return (rc,err,String(bytes:bytes,encoding:.utf8),imageHex(bytes))
}
func hashAPI(_ pid:Int32)->(Int32,Int32,String?) {
    var buf = [UInt8](repeating:0,count:20), err:Int32 = 0
    let rc = kernelHash(pid,&buf,20,&err)
    return (rc,err,rc == 0 ? imageHex(buf) : nil)
}
func encodedLength(_ hash:String)throws->Int {
    guard hash.utf8.allSatisfy({ (48...57).contains($0) || (97...102).contains($0) }), hash.utf8.count % 2 == 0 else {
        throw ImageStop("REFERENCE_FORMAT","参考 CDHash 不是偶数位的小写十六进制")
    }
    return hash.utf8.count / 2
}
func fileObject(_ path:String)throws->(UInt64,UInt64,String) {
    let fd = open(path,O_RDONLY|O_NONBLOCK|O_NOFOLLOW)
    guard fd >= 0 else { throw ImageStop("IMAGE_OBJECT_UNAVAILABLE","无法打开路径中的普通文件，errno=\(errno)") }
    let handle = FileHandle(fileDescriptor:fd,closeOnDealloc:true)
    var st = stat()
    guard fstat(fd,&st) == 0, st.st_mode & S_IFMT == S_IFREG, st.st_size <= 16*1024*1024 else { throw ImageStop("IMAGE_OBJECT_UNAVAILABLE","映像文件类型或大小未核准") }
    return try (UInt64(UInt32(bitPattern:st.st_dev)),st.st_ino,imageHex(SHA256.hash(data:handle.readToEnd() ?? Data())))
}
@_silgen_name("cg_qa_exec_region") private func execRegion(_ pid:Int32,_ dev:UnsafeMutablePointer<UInt64>,_ ino:UnsafeMutablePointer<UInt64>,_ start:UnsafeMutablePointer<UInt64>,_ err:UnsafeMutablePointer<Int32>)->Int32
func mappedObject(_ pid:Int32)->(Int32,Int32,UInt64,UInt64,UInt64) {
    var device:UInt64=0, inode:UInt64=0, start:UInt64=0, err:Int32=0
    let rc=execRegion(pid,&device,&inode,&start,&err)
    return (rc,err,device,inode,start)
}
func probeImage(pid:Int32,expected:String,sha:String,cdhash:String,
                readPath:(Int32)->(Int32,Int32,String?,String?) = pathAPI,
                readHash:(Int32)->(Int32,Int32,String?) = hashAPI,
                readFile:(String)throws->(UInt64,UInt64,String) = fileObject,
                checkMapping:(Int32)->(Int32,Int32,UInt64,UInt64,UInt64) = mappedObject) -> Fields {
    var r:Fields=["pid":Int(pid),"expected_path":expected,"expected_path_utf8_hex":imageHex(expected.utf8),
                  "path_rc":NSNull(),"path_errno":NSNull(),"actual_path":NSNull(),"actual_path_utf8_hex":NSNull(),
                  "csops_invoked":false,"csops_rc":NSNull(),"csops_errno":NSNull(),"csops_requested_length":20,"csops_actual_length":NSNull(),
                  "length_boundary":"csops 固定 20 字节，无实读长度返回；reference_length 是参考十六进制解码后的独立长度",
                  "reference_length":NSNull(),"expected_sha256":sha,"disk_sha256":NSNull(),"mapping_rc":NSNull(),"mapping_errno":NSNull(),"mapping_inode":NSNull(),"mapping_device":NSNull(),"kernel_cdhash":NSNull(),"reference_cdhash":cdhash]
    do {
        let (rc,err,actual,bytes)=readPath(pid)
        r["path_rc"]=rc
        if rc <= 0 { r["path_errno"]=err; throw ImageStop("PROC_PIDPATH_FAILED","内核进程路径读取失败") }
        guard let actual = actual, let bytes = bytes else { throw ImageStop("PROC_PATH_FORMAT","内核路径不是可识别的 UTF-8 名称") }
        r["actual_path"]=actual; r["actual_path_utf8_hex"]=bytes
        r["raw_path_equal"]=expected.utf8.elementsEqual(actual.utf8)
        let left = try readFile(expected), right = try readFile(actual)
        r["expected_dev"]=left.0; r["expected_inode"]=left.1; r["kernel_path_dev"]=right.0; r["kernel_path_inode"]=right.1
        r["disk_sha256"]=left.2; r["expected_sha256"]=sha
        guard left.0 == right.0 && left.1 == right.1 else { throw ImageStop("IMAGE_PATH_MISMATCH","期望路径与内核路径指向不同文件对象") }
        guard left.2 == sha && right.2 == sha else { throw ImageStop("DISK_SHA_MISMATCH","磁盘 SHA-256 不符合固定身份") }
        let length=try encodedLength(cdhash); r["reference_length"]=length
        guard length == 20 else { throw ImageStop("CDHASH_LENGTH_MISMATCH","参考摘要的可测长度不是 20 字节") }
        let (status,e,hash)=readHash(pid); r["csops_invoked"]=true; r["csops_rc"]=status
        if status != 0 { r["csops_errno"]=e; throw ImageStop("CSOPS_FAILED","内核运行映像 CDHash 读取失败") }
        guard let hash = hash else { throw ImageStop("CSOPS_UNAVAILABLE","调用未取得可核验摘要") }
        r["kernel_cdhash"]=hash
        guard hash == cdhash else { throw ImageStop("KERNEL_CDHASH_MISMATCH","实际内核 CDHash 不符合固定身份") }
        let mapping=checkMapping(pid)
        r["mapping_rc"]=mapping.0
        if mapping.0 != 0 {
            r["mapping_errno"]=mapping.1 == 0 ? NSNull() as Any : mapping.1
            throw ImageStop("IMAGE_VNODE_UNAVAILABLE","无法核准首个可执行映射的 vnode 和进程启动身份")
        }
        r["mapping_device"]=mapping.2; r["mapping_inode"]=mapping.3; r["process_start_us"]=mapping.4
        guard mapping.2 == left.0 && mapping.3 == left.1 else { throw ImageStop("IMAGE_VNODE_MISMATCH","实际执行映射与已打开文件不是同一 vnode") }
        let after=readPath(pid)
        guard after.0 > 0, let lastPath=after.2 else { throw ImageStop("IMAGE_CHANGED","映像路径在采证期间无法复读") }
        let lastExpected=try readFile(expected), lastActual=try readFile(lastPath)
        let lastMap=checkMapping(pid)
        guard lastExpected == left && lastActual == left && lastMap.0 == 0 && lastMap.2 == left.0 &&
              lastMap.3 == left.1 && lastMap.4 == mapping.4 else { throw ImageStop("IMAGE_CHANGED","路径、映射或进程启动身份在采证期间变化") }
        r["code"]="OK"; r["message"]="路径、映射 vnode、磁盘与内核摘要均核回"
    } catch {
        let reason = (error as? ImageStop) ?? ImageStop("IMAGE_UNAVAILABLE",String(describing:error))
        r["code"]=reason.code; r["message"]=reason.description
    }
    return r
}
func reportImage(_ report:Fields)->String {
    guard let data=try? JSONSerialization.data(withJSONObject:report,options:[.sortedKeys,.withoutEscapingSlashes]) else { return "IMAGE_REPORT_UNAVAILABLE" }
    return String(decoding:data,as:UTF8.self)
}
