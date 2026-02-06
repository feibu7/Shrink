ps_path=`pwd`
cd build
cmake -DCMAKE_INSTALL_PREFIX="/usr/local/llvm10" -DCMAKE_EXE_LINKER_FLAGS="-Wl,--no-as-needed -I/usr/local/include -L/usr/local/lib -lprotobuf -lpthread -lshuffleInfo" -DCMAKE_SHARED_LINKER_FLAGS="-Wl,--no-as-needed -I/usr/local/include -L/usr/local/lib -lprotobuf -lpthread  -lshuffleInfo" -DLLVM_ENABLE_RTTI=ON -DCMAKE_BUILD_TYPE=Debug -DLLVM_BUILD_TOOLS=OFF -DLLVM_ENABLE_PROJECTS=clang -DLLVM_TARGETS_TO_BUILD="X86" ${ps_path}/llvm/
make -j2
make install
