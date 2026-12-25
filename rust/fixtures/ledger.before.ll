; Public samples/ledger/core.cpp with eight rounds to exercise >=200 fused nodes.
; Apple Clang 21 -O1 -S -emit-llvm; function only, dso_local, no metadata.
define dso_local i64 @antirea_score(i32 noundef %0, i32 noundef %1) {
  %3 = zext i32 %0 to i64
  %4 = xor i64 %3, 2654435769
  %5 = zext i32 %1 to i64
  %6 = shl nuw nsw i64 %5, 17
  %7 = add nuw nsw i64 %6, %4
  %8 = xor i64 %5, 2246822507
  %9 = shl nuw nsw i64 %3, 9
  %10 = add nuw nsw i64 %8, %9
  br label %17

11:
  %12 = lshr i64 %46, 3
  %13 = xor i64 %12, %49
  %14 = add nuw nsw i64 %5, %3
  %15 = mul i64 %14, 2654435769
  %16 = add i64 %13, %15
  ret i64 %16

17:
  %18 = phi i64 [ 0, %2 ], [ %47, %41 ]
  %19 = phi i64 [ %10, %2 ], [ %46, %41 ]
  %20 = phi i64 [ %7, %2 ], [ %49, %41 ]
  %21 = lshr i64 %20, 13
  %22 = xor i64 %21, %20
  %23 = mul i64 %22, 3266489909
  %24 = mul nuw nsw i64 %18, 73244475
  %25 = add nuw nsw i64 %24, 668265263
  %26 = xor i64 %23, %25
  %27 = add i64 %26, %19
  %28 = xor i64 %27, %23
  %29 = and i64 %28, 1
  %30 = icmp eq i64 %29, 0
  br i1 %30, label %36, label %31

31:
  %32 = shl i64 %27, 7
  %33 = lshr i64 %27, 11
  %34 = xor i64 %32, %33
  %35 = add i64 %34, %23
  br label %41

36:
  %37 = shl i64 %27, 11
  %38 = lshr i64 %27, 5
  %39 = add i64 %37, %38
  %40 = xor i64 %39, %23
  br label %41

41:
  %42 = phi i64 [ %35, %31 ], [ %40, %36 ]
  %43 = shl i64 %27, 9
  %44 = xor i64 %43, %27
  %45 = lshr i64 %44, 5
  %46 = add i64 %45, %44
  %47 = add nuw nsw i64 %18, 1
  %48 = mul i64 %47, -7046029254386353131
  %49 = xor i64 %42, %48
  %50 = icmp eq i64 %47, 8
  br i1 %50, label %11, label %17
}
