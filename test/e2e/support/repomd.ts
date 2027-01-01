/** Script Python (dans le conteneur) : repomd.xml des trois documents non compressés de /ours/repodata. */
export const WRITE_REPOMD = `import hashlib
entries = ''
for name in ('primary', 'filelists', 'other'):
    data = open('/ours/repodata/%s.xml' % name, 'rb').read()
    entries += '<data type="%s"><checksum type="sha256">%s</checksum><location href="repodata/%s.xml"/><timestamp>1</timestamp><size>%d</size></data>' % (name, hashlib.sha256(data).hexdigest(), name, len(data))
open('/ours/repodata/repomd.xml', 'w').write('<?xml version="1.0" encoding="UTF-8"?><repomd xmlns="http://linux.duke.edu/metadata/repo"><revision>1</revision>%s</repomd>' % entries)`;
