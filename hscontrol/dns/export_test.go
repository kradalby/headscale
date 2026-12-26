package dns

// Reload reads the file as a watcher event does.
func (e *ExtraRecordsMan) Reload() { e.updateRecords() }
