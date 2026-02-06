echo "Setup Env"
if [ -f "/usr/local/llvm10/bin/clang" ] &&
   [ -f "/usr/local/llvm10/bin/clang++" ] &&
   [ -f "/usr/local/binutils2.36.1/bin/ld.gold" ]; then
	echo "Build Success"
	mv  /usr/bin/ld /usr/bin/ld-orig
	ln -s /usr/local/binutils2.36.1/bin/ld.gold /usr/bin/ld
	ln -s /usr/local/llvm10/bin/clang /usr/bin/psc
	ln -s /usr/local/llvm10/bin/clang /usr/bin/psc++
else
	echo "Build Error"
fi
