/// Compile this adapter only in targets that include both diagnostics modules.
extension Diagnostics40Publisher.Recorder {
    /// Capture the instance, never a cached reading or a replaceable global.
    static func live(_ recorder: Diagnostics40Recorder) -> Self {
        .afterSnapshot { run, seq in
            let input = recorder.reading(snapshotRun: run, maxSeq: seq)
            return (input.watermark, input.gaps)
        }
    }
}
