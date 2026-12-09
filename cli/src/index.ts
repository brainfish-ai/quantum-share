#!/usr/bin/env node

/**
 * Quantum Share CLI
 * Command-line interface for creating and retrieving secrets
 */

import { Command } from 'commander';
import chalk from 'chalk';
import ora from 'ora';
import { readFileSync } from 'fs';
import { encryptString, decryptString, generateKey, bytesToBase64Url, base64UrlToBytes } from '@quantum-share/crypto';

const program = new Command();

program
  .name('quantum-share')
  .description('Post-quantum secure secret sharing CLI')
  .version('1.0.0');

program
  .command('create')
  .description('Create a new secret')
  .option('-s, --secret <text>', 'Secret text')
  .option('-f, --file <path>', 'Read secret from file')
  .option('-p, --passphrase <passphrase>', 'Optional passphrase')
  .option('-e, --expiry <duration>', 'Expiry duration (1h, 1d, 1w)', '1d')
  .option('--no-one-time', 'Allow multiple views')
  .option('--api-url <url>', 'API URL', 'http://localhost:3001')
  .action(async (options) => {
    try {
      let secret: string;

      if (options.secret) {
        secret = options.secret;
      } else if (options.file) {
        secret = readFileSync(options.file, 'utf-8');
      } else {
        console.error(chalk.red('Error: Must provide --secret or --file'));
        process.exit(1);
      }

      const spinner = ora('Creating secret...').start();

      // Encrypt
      const { encrypted, key } = await encryptString(
        secret,
        undefined,
        options.passphrase
      );

      // Send to API
      const response = await fetch(`${options.apiUrl}/api/secrets`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          encrypted,
          expiry: options.expiry,
          oneTime: options.oneTime !== false,
          hasPassphrase: !!options.passphrase,
          isFile: !!options.file,
        }),
      });

      if (!response.ok) {
        const error = await response.json() as { error?: string };
        throw new Error(error.error || 'Failed to create secret');
      }

      const data = await response.json() as { id: string; expiresAt: number; oneTime: boolean; mode: string };

      spinner.succeed('Secret created!');

      // Build share URL
      const keyFragment = bytesToBase64Url(key);
      const baseUrl = options.apiUrl.replace(/:\d+$/, ''); // Remove port for web URL
      const shareUrl = `${baseUrl}/s/${data.id}#${keyFragment}`;

      console.log('\n' + chalk.bold('Share URL:'));
      console.log(chalk.cyan(shareUrl));
      console.log(
        '\n' +
          chalk.yellow('⚠️  Copy this URL now. It won\'t be shown again.')
      );
      console.log(
        chalk.gray(
          `Expires: ${new Date(data.expiresAt).toLocaleString()}`
        )
      );
      console.log(chalk.gray(`One-time: ${options.oneTime !== false ? 'Yes' : 'No'}`));
    } catch (error) {
      console.error(chalk.red('Error:'), error instanceof Error ? error.message : error);
      process.exit(1);
    }
  });

program
  .command('get')
  .description('Retrieve a secret')
  .argument('<url>', 'Secret URL')
  .option('-p, --passphrase <passphrase>', 'Passphrase if required')
  .option('--api-url <url>', 'API URL', 'http://localhost:3001')
  .action(async (url: string, options) => {
    try {
      // Parse URL
      const urlObj = new URL(url);
      const id = urlObj.pathname.split('/').pop();
      const keyFragment = urlObj.hash.slice(1);

      if (!id || !keyFragment) {
        throw new Error('Invalid URL format');
      }

      const spinner = ora('Retrieving secret...').start();

      // Fetch encrypted data
      const response = await fetch(`${options.apiUrl}/api/secrets/${id}/decrypt`, {
        method: 'POST',
      });

      if (!response.ok) {
        const error = await response.json() as { error?: string };
        throw new Error(error.error || 'Failed to retrieve secret');
      }

      const data = await response.json() as { encrypted: any; metadata: { oneTime: boolean } };

      // Decrypt
      const key = base64UrlToBytes(keyFragment);
      const plaintext = await decryptString(
        data.encrypted,
        key,
        options.passphrase
      );

      spinner.succeed('Secret retrieved!');

      console.log('\n' + chalk.bold('Decrypted Secret:'));
      console.log(chalk.green('─'.repeat(50)));
      console.log(plaintext);
      console.log(chalk.green('─'.repeat(50)));

      if (data.metadata.oneTime) {
        console.log(
          '\n' + chalk.yellow('⚠️  This secret has been permanently deleted.')
        );
      }
    } catch (error) {
      console.error(chalk.red('Error:'), error instanceof Error ? error.message : error);
      process.exit(1);
    }
  });

program.parse();
