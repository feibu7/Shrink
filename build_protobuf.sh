ps_path=`pwd`

#build and install protobuf

cd ${ps_path}/src

cd ${ps_path}/src/protobuf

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
