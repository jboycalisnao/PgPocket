# pgpocket

Official JavaScript/TypeScript SDK for **PgPocket**.

## Installation

```bash
npm install pgpocket
```

## Quick Start

```ts
import { PgPocket } from 'pgpocket';

const pg = new PgPocket('http://127.0.0.1:8090');

// Authenticate
await pg.collection('users').authWithPassword('user@example.com', 'password123');

// List records
const page = await pg.collection('posts').getList(1, 20, { sort: '-created' });

// Create a record
const post = await pg.collection('posts').create({ title: 'Hello PgPocket' });

// Subscribe to realtime updates
const unsubscribe = pg.subscribe('posts', (event) => {
  console.log(event.action, event.record);
});
```
