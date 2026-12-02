const express = require('express');
const http = require('http');
const { Server } = require('socket.io');
const path = require('path');

const app = express();
const server = http.createServer(app);
const io = new Server(server, { cors: { origin: '*' } });

app.get('/', (req, res) => res.sendFile(path.join(__dirname, 'index.html')));

const MAX_VOICE = 4;

const servers = {
  'ANA-ODA': {
    id: 'ANA-ODA',
    name: 'Mentality Sunucusu',
    icon: 'M',
    channels: [
      { id: 'c-genel', name: 'genel', type: 'text' },
      { id: 'v-genel', name: 'Genel', type: 'voice' }
    ],
    messages: { 'c-genel': [] },
    voiceUsers: {}, // socketId: { username, channelId, isSharing, isMuted, isDeafened, streamId }
    members: {}     // socketId: { username }
  }
};

io.on('connection', (socket) => {
  let currentUser = 'Misafir';
  let currentServerId = null;

  const leaveVoiceInternal = () => {
    const srv = servers[currentServerId];
    if (srv && srv.voiceUsers[socket.id]) {
      delete srv.voiceUsers[socket.id];
      io.to(currentServerId).emit('update-voice-users', srv.voiceUsers);
    }
  };

  socket.on('create-server', ({ serverName, template, username }, callback) => {
    const code = Math.random().toString(36).substring(2, 7).toUpperCase();
    let channels = [
      { id: 'c-genel', name: 'genel', type: 'text' },
      { id: 'v-genel', name: 'Genel', type: 'voice' }
    ];
    if (template === 'Oyun') {
      channels = [
        { id: 'c-genel', name: 'genel-sohbet', type: 'text' },
        { id: 'c-klipler', name: 'klipler-ve-yayin', type: 'text' },
        { id: 'v-oyun', name: 'Oyun Odası', type: 'voice' }
      ];
    } else if (template === 'Arkadaşlar') {
      channels = [
        { id: 'c-genel', name: 'muhabbet', type: 'text' },
        { id: 'v-yayin', name: 'Film & Ekran Paylaşımı', type: 'voice' }
      ];
    }
    const messages = {};
    channels.filter(c => c.type === 'text').forEach(c => (messages[c.id] = []));
    const name = (serverName && serverName.trim()) || `${username || 'Misafir'} Sunucusu`;
    servers[code] = {
      id: code, name, icon: name[0].toUpperCase(),
      channels, messages, voiceUsers: {}, members: {}
    };
    callback(servers[code]);
  });

  socket.on('join-server', ({ serverId, username }, callback) => {
    const srv = servers[String(serverId || '').toUpperCase()];
    if (!srv) return callback({ error: 'Sunucu bulunamadı! Davet kodunu kontrol et.' });

    if (currentServerId && servers[currentServerId]) {
      leaveVoiceInternal();
      delete servers[currentServerId].members[socket.id];
      io.to(currentServerId).emit('update-members', servers[currentServerId].members);
      socket.leave(currentServerId);
    }

    currentServerId = srv.id;
    currentUser = String(username || 'Misafir').slice(0, 24);
    socket.join(currentServerId);
    srv.members[socket.id] = { username: currentUser };

    callback({ server: srv });
    io.to(currentServerId).emit('update-members', srv.members);
    io.to(currentServerId).emit('update-voice-users', srv.voiceUsers);
  });

  socket.on('create-channel', ({ name, type }) => {
    const srv = servers[currentServerId];
    if (!srv || !name) return;
    const id = (type === 'text' ? 'c-' : 'v-') + Date.now();
    const clean = type === 'text' ? String(name).toLowerCase().trim().replace(/\s+/g, '-') : String(name).trim();
    srv.channels.push({ id, name: clean.slice(0, 32), type });
    if (type === 'text') srv.messages[id] = [];
    io.to(currentServerId).emit('channels-updated', srv.channels);
  });

  socket.on('send-message', ({ channelId, text }) => {
    const srv = servers[currentServerId];
    if (!srv || !srv.messages[channelId] || !text) return;
    const msg = {
      username: currentUser,
      text: String(text).slice(0, 1000),
      time: new Date().toLocaleTimeString('tr-TR', { hour: '2-digit', minute: '2-digit' })
    };
    srv.messages[channelId].push(msg);
    if (srv.messages[channelId].length > 60) srv.messages[channelId].shift();
    io.to(currentServerId).emit('new-message', { channelId, msg });
  });

  socket.on('join-voice', ({ channelId }, callback) => {
    const srv = servers[currentServerId];
    if (!srv) return callback({ error: 'Sunucu yok.' });
    const peers = Object.keys(srv.voiceUsers).filter(id => id !== socket.id && srv.voiceUsers[id].channelId === channelId);
    if (peers.length >= MAX_VOICE - 1) return callback({ error: 'Ses kanalı dolu (en fazla 4 kişi).' });
    srv.voiceUsers[socket.id] = {
      username: currentUser, channelId,
      isSharing: false, isMuted: false, isDeafened: false, streamId: null
    };
    callback({ peers });
    io.to(currentServerId).emit('update-voice-users', srv.voiceUsers);
  });

  socket.on('leave-voice', leaveVoiceInternal);

  socket.on('voice-state', (state) => {
    const srv = servers[currentServerId];
    if (srv && srv.voiceUsers[socket.id]) {
      const { isSharing, isMuted, isDeafened, streamId } = state || {};
      Object.assign(srv.voiceUsers[socket.id], { isSharing: !!isSharing, isMuted: !!isMuted, isDeafened: !!isDeafened, streamId: streamId || null });
      io.to(currentServerId).emit('update-voice-users', srv.voiceUsers);
    }
  });

  // WebRTC sinyalleşme (offer / answer / ICE)
  socket.on('signal', ({ to, signal }) => {
    io.to(to).emit('signal', { from: socket.id, signal });
  });

  socket.on('disconnect', () => {
    const srv = servers[currentServerId];
    if (!srv) return;
    leaveVoiceInternal();
    delete srv.members[socket.id];
    io.to(currentServerId).emit('update-members', srv.members);
  });
});

const PORT = process.env.PORT || 3000;
server.listen(PORT, '0.0.0.0', () => {
  console.log(`✅ Sunucu hazır: http://localhost:${PORT}`);
});
