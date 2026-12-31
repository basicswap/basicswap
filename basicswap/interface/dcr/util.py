# -*- coding: utf-8 -*-

# Copyright (c) 2024 tecnovert
# Copyright (c) 2025-2026 The Basicswap developers
# Distributed under the MIT software license, see the accompanying
# file LICENSE or http://www.opensource.org/licenses/mit-license.php.

import os
import select
import subprocess


def createDCRWallet(args, hex_seed, password, logging, delay_event):
    logging.info("Creating DCR wallet")

    pipe_r, pipe_w = os.pipe()  # subprocess.PIPE is buffered, blocks when read

    if os.name == "nt":
        str_args = " ".join(args)
        p = subprocess.Popen(
            str_args, shell=True, stdin=subprocess.PIPE, stdout=pipe_w, stderr=pipe_w
        )
    else:
        p = subprocess.Popen(args, stdin=subprocess.PIPE, stdout=pipe_w, stderr=pipe_w)

    created = False

    def readOutput():
        nonlocal created
        buf = os.read(pipe_r, 1024).decode("utf-8")
        response = None
        if created:
            pass
        elif "Opened wallet" in buf:
            created = True
        elif (
            "Enter the private passphrase for your new wallet" in buf
            or "Confirm passphrase" in buf
        ):
            response = (password + "\n").encode("utf-8")
        elif "Do you want to add an additional layer of encryption" in buf:
            response = b"n\n"
        elif "Do you have an existing wallet seed" in buf:
            response = b"y\n"
        elif "Enter existing wallet seed" in buf:
            response = (hex_seed + "\n").encode("utf-8")
        elif "Do you have a wallet birthday we should rescan from" in buf:
            response = b"no\n"
        elif (
            "Do you have an additional account to import from an extended public key"
            in buf
        ):
            response = b"no\n"
        elif "Creating the wallet" in buf:
            pass
        elif "Seed input successful" in buf:
            pass
        elif "Upgrading database from version" in buf:
            pass
        elif "Ticket commitments db upgrade done" in buf:
            pass
        elif "The wallet has been created successfully" in buf:
            pass
        else:
            raise ValueError(f"Unexpected output: {buf}")
        if response is not None:
            p.stdin.write(response)
            p.stdin.flush()

    try:
        while p.poll() is None:
            if os.name == "nt":
                readOutput()
                delay_event.wait(0.1)
                continue
            while len(select.select([pipe_r], [], [], 0)[0]) == 1:
                readOutput()
                delay_event.wait(0.1)
    except Exception as e:
        logging.error(f"dcrwallet --create failed: {e}")
        raise
    finally:
        if p.poll() is None:
            p.terminate()
        os.close(pipe_r)
        os.close(pipe_w)
        p.stdin.close()
    if p.returncode != 0:
        raise ValueError(f"dcrwallet --create exited with code {p.returncode}")
