sudo apt update
sudo apt install libncurses5-dev libncursesw5-dev

gcc ui.c -o liteguard-ui -lncurses
