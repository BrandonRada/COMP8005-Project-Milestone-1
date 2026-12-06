# COMP 8005 - Milestone 3

This Project implements the COMP 8005 Project Milestone 3.

The Program/System is made up of two processes:

- Controller 	- Acts as the TCP Server and manages the task, target hash, worker state, and the result.

- Worker 	- Acts as the TCP Client and searches an assigned keyspace, utilizes multithreading, hashing candidate passwords until a matching hash is found (or not found).

The Controller and Worker(s) communicate with each other using TCP messages.

## Requirements
- Linux
- GCC
- Make

## Building
From the project directory, run in terminal:
make build
- This created the ./controller and ./worker

To remove the compiled files:
make clean

## Running
Open two terminals
EXAMPLE:
In the first, start the controller:
./controller --port 9000 --password '!!' --charset-file safe-charset.txt --timeout-ms 1000 --workers 2 

In the second, start the worker:
./worker --host 127.0.0.1 --port 9000 --id 900 --heartbeat-ms 100 --threads 1

In the third, start the worker:
./worker --host 127.0.0.1 --port 9000 --id 901 --heartbeat-ms 100 --threads 1

Testing Commands:
Controller:
--show-adaptive-lease     	Show adaptive lease calculations

Worker:
--test-exit-after-assign  	Exit after receiving an assignment (testing)
--test-duplicate-result  	Send the first accepted result twice (testing)

Checkpoints:
./controller --port 9000 --password '!!' --charset-file safe-charset.txt --timeout-ms 1000 --workers 1 --checkpoint checkpoint-files/test-checkpoint.json --checkpoint-ms 200

./worker --host 127.0.0.1 --port 9000 --id 900 --heartbeat-ms 100 --threads 1

You will see several messages inside both terminals.
In order to more consistantly see heartbeat messages, make the --heartbeat-ms setting shorter (ex. 100).

## Command Help
Both of the programs have a command --help which provides insight into each setting.:
- Controller 	- ./controller --help
- Worker 	- ./worker --help

## Protocol
The main TCP messages used are:
- ASSIGN 	- Controller assigns a task to the worker
- START 	- Worker reports that it has started working on the task
- HEARTBEAT 	- Worker reports that it is still active and shows its progress
- RESULT 	- Worker reports what it found
- COMPLETE 	- Controller reports that the task is complete and if the result was accepted

## Files
These are the files that come with the project:
- controller.c		- This is the Controller code
- worker.c		- This is the Worker code
- protocol.c		- This contains TCP send and receive helpers
- protocol.h		- This contains TCP protocol helper declerations
- common.h		- This contains constants that are used in multiple files
- Makefile		- This is the build config
- safe-charset.txt	- This is the Projects safe character set that is used for both the Controller and Worker
- README.md		- This is the project documentation
