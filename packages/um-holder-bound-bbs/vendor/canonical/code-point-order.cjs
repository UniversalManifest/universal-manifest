// RDFC-1.0 section 3.2: UTF-8 byte order equals Unicode code-point order.
module.exports = (a, b) => Buffer.compare(Buffer.from(a, 'utf8'), Buffer.from(b, 'utf8'));
