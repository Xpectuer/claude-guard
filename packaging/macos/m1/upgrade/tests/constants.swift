import Foundation
let embeddedNewFiles = ["job.plist":Data("plist-new".utf8),"recovery":Data("new".utf8),"verify":Data("verifier".utf8)]
let oldData = ["job.plist":Data("plist-old".utf8),"recovery":Data("old".utf8),"verify":Data("verifier".utf8)]
let oldRelease = Release(version:"1",files:oldData.mapValues(digest),cdhash:"old")
let newRelease = Release(version:"2",files:embeddedNewFiles.mapValues(digest),cdhash:"new")
let buildID = "fs-test"

let oldUsesImage = false
