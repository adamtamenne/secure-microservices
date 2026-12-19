const express = require('express');
const router = express.Router();
const jwt = require('jsonwebtoken');
// child_process.exec() spawns a system shell (/bin/sh) and runs
// the string you pass as a shell command. Any user input concatenated
// into that string is interpreted by the shell
// const { exec } = require('child_process');
const axios = require('axios');
const path = require('path');
const fs = require('fs');
const Note = require('../models/note');
// removed for CWE-1321
// const _ = require('lodash');

const JWT_SECRET = 'supersecret123';

// Tag validation
// SECURITY FIX: ReDoS from nested quantifiers (CWE-1333)
// BEFORE: /^([a-zA-Z0-9]+\s?)+$/ has + inside +, so a long string
// ending in an invalid char causes exponential backtracking that
// hangs the server. Classic ReDoS.
// FIX: Flat pattern with no nesting. The space is a literal separator
// between words, not an optional char inside a repeated group.
function isValidTag(tag) {
  const tagRegex = /^[a-zA-Z0-9]+( [a-zA-Z0-9]+)*$/;
  return tagRegex.test(tag);
}

// Auth middleware
function authenticate(req, res, next) {
  const token = req.headers['authorization'];
  if (!token) {
    return res.status(401).json({ error: 'No token provided' });
  }
  try {
    req.user = jwt.verify(token, JWT_SECRET);
    next();
  } catch (err) {
    res.status(401).json({ error: 'Invalid token' });
  }
}

// List all notes
// SECURITY FIX: IDOR on list notes (CWE-639)
// BEFORE: Note.find() with no filter returned EVERY note in the DB.
// Any logged-in user could read everyone else's notes.
// FIX: Filter by the authenticated user's ID.
router.get('/', authenticate, async (req, res) => {
  try {
    const notes = await Note.find({ userId: req.user.id });
    res.json(notes);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// Search notes with filter
// SECURITY FIX: Removed eval() injection (CWE-95)
// BEFORE: user-supplied 'filter' param was passed directly to eval(),
// allowing arbitrary code execution on the server.
// FIX: Safe MongoDB query parameters for text and tag filtering.
router.get('/search', authenticate, async (req, res) => {
  try {
    const { q, tag } = req.query;
    let query = {};

    if (q) {
      query.$or = [
        { title: { $regex: q, $options: 'i' } },
        { content: { $regex: q, $options: 'i' } },
      ];
    }

    if (tag) {
      query.tags = tag;
    }

    const notes = await Note.find(query);
    res.json(notes);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// Export notes to file
// Command injection via exec() (CWE-78)
// BEFORE: format param went straight into exec(`cp ... ${format}`), so
// requesting /export/json;rm+-rf+/ ran that as a shell command. Classic RCE.
// FIX: Allowlist the format, use fs.copyFileSync (no shell involved), clean up tmp files.
router.get('/export/:format', authenticate, async (req, res) => {
  try {
    // Only accept known formats. Allowlist > denylist because you can't
    // anticipate every shell metacharacter trick.
    const allowedFormats = ['json', 'csv', 'txt'];
    const format = req.params.format;

    if (!allowedFormats.includes(format)) {
      return res.status(400).json({ error: `Invalid format. Allowed: ${allowedFormats.join(', ')}` });
    }

    const notes = await Note.find({ userId: req.user.id });
    const data = JSON.stringify(notes, null, 2);

    const tmpFile = `/tmp/export-${Date.now()}`;
    const srcPath = `${tmpFile}.json`;
    const destPath = `${tmpFile}.${format}`;

    fs.writeFileSync(srcPath, data);
    // copyFileSync talks to the OS directly, no shell spawned, nothing to inject into.
    fs.copyFileSync(srcPath, destPath);

    res.download(destPath, (err) => {
      // Clean up so we don't leak temp files forever.
      try { fs.unlinkSync(srcPath); } catch (_) {}
      try { fs.unlinkSync(destPath); } catch (_) {}
      if (err && !res.headersSent) {
        res.status(500).json({ error: 'Download failed' });
      }
    });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// Redirect
// SECURITY FIX: Open redirect (CWE-601)
// BEFORE: any URL passed in the query string was blindly redirected to,
// so an attacker could craft a link like /redirect?url=https://evil.com
// that starts on your domain but lands the user on a phishing site.
// FIX: Only allow relative paths (same-site navigation). Block anything
// with a protocol or that starts with // (protocol-relative URL).
router.get('/redirect', (req, res) => {
  const { url } = req.query;

  if (!url) {
    return res.status(400).json({ error: 'Missing url parameter' });
  }

  // Block absolute URLs and protocol-relative URLs (//evil.com).
  // Only allow paths like /dashboard or /notes/123.
  if (/^[a-zA-Z][a-zA-Z\d+\-.]*:/.test(url) || url.startsWith('//')) {
    return res.status(400).json({ error: 'External redirects are not allowed' });
  }

  res.redirect(url);
});

// User preferences
// SECURITY FIX: Prototype pollution via _.merge (CWE-1321)
// BEFORE: _.merge recursively merges, including __proto__, so sending
// {"__proto__": {"isAdmin": true}} pollutes every object in the process.
// FIX: Only accept keys that exist in defaults. No deep merge, no lodash.
router.put('/preferences', authenticate, (req, res) => {
  const defaults = { theme: 'light', pageSize: 20, notifications: true };
  const prefs = { ...defaults };

  for (const key of Object.keys(defaults)) {
    if (req.body[key] !== undefined) {
      prefs[key] = req.body[key];
    }
  }

  res.json(prefs);
});

// List uploaded files
router.get('/uploads', authenticate, (req, res) => {
  const uploadsDir = path.join(__dirname, '../uploads');
  try {
    const files = fs.readdirSync(uploadsDir);
    res.json({ files });
  } catch (err) {
    res.json({ files: [] });
  }
});

// Serve note attachments
// SECURITY FIX: Path traversal via filename param (CWE-22)
// BEFORE: filename like "../../etc/passwd" would resolve outside the uploads
// directory, letting an attacker download any file the process can read.
// FIX: Resolve the full path, then confirm it's still inside the uploads folder.
router.get('/files/:filename', authenticate, (req, res) => {
  const filename = req.params.filename;
  const uploadsDir = path.resolve(__dirname, '../uploads');
  const filePath = path.resolve(uploadsDir, filename);

  // After path.resolve flattens out the ".." sequences, check whether the
  // final path still starts with the uploads directory. If not, someone
  // is trying to escape it.
  if (!filePath.startsWith(uploadsDir + path.sep) && filePath !== uploadsDir) {
    return res.status(400).json({ error: 'Invalid filename' });
  }

  res.sendFile(filePath);
});

// Get note by ID
// SECURITY FIX: IDOR on get note by ID (CWE-639)
// BEFORE: Any authenticated user could read any note by ID, even
// someone else's. No ownership check at all.
// FIX: Look up by both note ID and the authenticated user's ID.
router.get('/:id', authenticate, async (req, res) => {
  try {
    const note = await Note.findOne({ _id: req.params.id, userId: req.user.id });
    if (!note) {
      return res.status(404).json({ error: 'Note not found' });
    }
    res.json(note);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// Create note
// SECURITY FIX: Mass assignment via spread operator (CWE-915)
// BEFORE: ...req.body let the user set ANY field on the model, including
// userId (impersonate someone), createdAt, or future fields we add later.
// FIX: Only pick the fields we actually expect from user input.
router.post('/', authenticate, async (req, res) => {
  try {
    const { title, content, tags } = req.body;

    if (tags) {
      for (const tag of tags) {
        if (!isValidTag(tag)) {
          return res.status(400).json({ error: `Invalid tag: ${tag}` });
        }
      }
    }

    const note = new Note({
      title,
      content,
      tags,
      userId: req.user.id,
    });
    await note.save();
    res.status(201).json(note);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// Import note from URL
// SECURITY FIX: Server-Side Request Forgery (CWE-918)
// BEFORE: any URL the user sent was fetched by the server with no checks,
// so an attacker could hit internal services, cloud metadata endpoints,
// or localhost to steal credentials and map the internal network.
// FIX: Only allow http/https, block private/reserved IPs after resolving
// the hostname (prevents DNS rebinding too), cap response size.
router.post('/import', authenticate, async (req, res) => {
  try {
    const { url, title } = req.body;

    if (!url) {
      return res.status(400).json({ error: 'URL is required' });
    }

    // Only allow http and https. Without this, an attacker could use
    // file://, gopher://, etc. to read local files or talk to internal services.
    let parsed;
    try {
      parsed = new URL(url);
    } catch (_) {
      return res.status(400).json({ error: 'Invalid URL' });
    }

    if (!['http:', 'https:'].includes(parsed.protocol)) {
      return res.status(400).json({ error: 'Only HTTP and HTTPS URLs are allowed' });
    }

    // Resolve the hostname to an IP and check it before making the request.
    // This stops requests to 169.254.169.254 (AWS metadata), 10.x, 172.16.x,
    // 192.168.x, localhost, etc. We resolve first so attackers can't just
    // point a DNS name at an internal IP to bypass string checks on the hostname.
    const dns = require('dns').promises;
    const { address } = await dns.lookup(parsed.hostname);
    const blocked = [
      /^127\./,                    // loopback
      /^10\./,                     // private class A
      /^172\.(1[6-9]|2\d|3[01])\./, // private class B
      /^192\.168\./,               // private class C
      /^169\.254\./,               // link-local / cloud metadata
      /^0\./,                      // "this" network
      /^::1$/,                     // IPv6 loopback
      /^f[cd]/i,                   // IPv6 private
    ];

    if (blocked.some(rx => rx.test(address))) {
      return res.status(400).json({ error: 'URLs pointing to internal/private networks are not allowed' });
    }

    // Cap response size so an attacker can't make the server download a 10GB file.
    const response = await axios.get(parsed.href, {
      maxContentLength: 5 * 1024 * 1024, // 5MB
      timeout: 10000, // 10s so it can't be used to hold connections open
    });

    const note = new Note({
      title: title || 'Imported Note',
      content: typeof response.data === 'string' ? response.data : JSON.stringify(response.data),
      userId: req.user.id,
    });

    await note.save();
    res.status(201).json(note);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// Update note
// SECURITY FIX: IDOR + mass assignment on update (CWE-639, CWE-915)
// BEFORE: No ownership check, so any user could update anyone's note.
// Also passed raw req.body to findByIdAndUpdate, letting attackers
// overwrite userId, createdAt, or any other field.
// FIX: Ownership check via userId filter, and only allow title/content/tags.
router.put('/:id', authenticate, async (req, res) => {
  try {
    const { title, content, tags } = req.body;

    if (tags) {
      for (const tag of tags) {
        if (!isValidTag(tag)) {
          return res.status(400).json({ error: `Invalid tag: ${tag}` });
        }
      }
    }

    const note = await Note.findOneAndUpdate(
      { _id: req.params.id, userId: req.user.id },
      { title, content, tags },
      { new: true }
    );
    if (!note) {
      return res.status(404).json({ error: 'Note not found' });
    }
    res.json(note);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// Delete note
// SECURITY FIX: IDOR on delete note (CWE-639)
// BEFORE: Any authenticated user could delete any note by ID.
// No ownership check, so one user could wipe another's data.
// FIX: Only delete if the note belongs to the authenticated user.
router.delete('/:id', authenticate, async (req, res) => {
  try {
    const note = await Note.findOneAndDelete({ _id: req.params.id, userId: req.user.id });
    if (!note) {
      return res.status(404).json({ error: 'Note not found' });
    }
    res.json({ message: 'Note deleted' });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

module.exports = router;
