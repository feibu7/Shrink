ps_path=`pwd`

#GCC7_PATH="/usr/local/gcc7"
#export PATH="$GCC7_PATH/bin:$PATH"
#export CC="$GCC7_PATH/bin/gcc"
#export CXX="$GCC7_PATH/bin/g++"

# build and install protobuf
echo "Compile protobuf"

cd ${ps_path}/src


cd ${ps_path}/src/protobuf
# 构建流程（根据版本可能需要 autogen.sh，也可能直接用 cmake）
./autogen.sh
./configure
make -j$(nproc)
make install
ldconfig

# compile protobuf_def
function replace_gold {
	cp "$protobuf/shuffleInfo.pb.h" "$gold/shuffleInfo.pb.h"
    cp "$protobuf/shuffleInfo.pb.cc" "$gold/shuffleInfo.pb.cc"
	cp "$protobuf/shuffleInfo.so" "$gold/libshuffleInfo.so"
}

function replace_llvm {
	cp "$protobuf/shuffleInfo.pb.h" "$llvm/include/llvm/Support/shuffleInfo.pb.h"
	cp "$protobuf/shuffleInfo.pb.h" "/usr/local/include/shuffleInfo.pb.h"
}

function compile_protobuf {
	cd $protobuf
	protoc --proto_path="$protobuf" --cpp_out=. "$protobuf/shuffleInfo.proto"
	protoc --proto_path="$protobuf" --python_out=. "$protobuf/shuffleInfo.proto"
	c++ -fPIC -g -shared "$protobuf/shuffleInfo.pb.cc" -o "$protobuf/shuffleInfo.so" -std=c++11 `pkg-config --cflags --libs protobuf`
	
	USER=`whoami`
	chmod 755 "$protobuf/shuffleInfo.so"
	chown $USER:$USER "$protobuf/shuffleInfo.so" "$protobuf/shuffleInfo.pb.cc" "$protobuf/shuffleInfo_pb2.py"
	
	cp "$protobuf/shuffleInfo.so" "/usr/lib/libshuffleInfo.so"
	cp "$protobuf/shuffleInfo.so" "/usr/local/lib/libshuffleInfo.so"

	cp "$protobuf/shuffleInfo_pb2.py" "${ps_path}/src/python/shuffleInfo_pb2.py"
	cp "$protobuf/shuffleInfo.pb.h" "/usr/local/include/shuffleInfo.pb.h"
}

protobuf="${ps_path}/src/protobuf_def"
gold="${ps_path}/src/binutils-2.36.1/gold"
llvm="${ps_path}/src/llvm10/llvm"

echo "Compile protobuf_def"
compile_protobuf
replace_gold
replace_llvm

# compile LLVM
echo "Compile LLVM v10.0.0"
cd ${ps_path}/src/llvm10
mkdir build
cd build
cmake -DCMAKE_INSTALL_PREFIX="/usr/local/llvm10" -DCMAKE_EXE_LINKER_FLAGS="-Wl,--no-as-needed -I/usr/local/include -L/usr/local/lib -lprotobuf -lpthread -lshuffleInfo" -DCMAKE_SHARED_LINKER_FLAGS="-Wl,--no-as-needed -I/usr/local/include -L/usr/local/lib -lprotobuf -lpthread  -lshuffleInfo" -DLLVM_ENABLE_RTTI=ON -DCMAKE_BUILD_TYPE=Debug -DLLVM_BUILD_TOOLS=OFF -DLLVM_ENABLE_PROJECTS=clang -DLLVM_TARGETS_TO_BUILD="X86" ${ps_path}/src/llvm10/llvm/
make -j$(nproc)
make install

# compile binutils
echo "Compile binutils"
cd ${ps_path}/src/binutils-2.36.1
mkdir build
cd build
CFLAGS="-O0 -g" CXXFLAGS="-O0 -g" ../configure --prefix="/usr/local/binutils2.36.1/" --enable-gold --enable-plugins --enable-debug LDFLAGS='-Wl,--no-as-needed -L/usr/local/lib -lprotobuf -lshuffleInfo' LIBS='-lshuffleInfo -lprotobuf'
make -j$(nproc)
make install
if [ $? -ne 0 ];then
	echo "build binutils failed."
	exit 1
fi
