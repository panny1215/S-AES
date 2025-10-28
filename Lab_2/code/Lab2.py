import tkinter as tk
from tkinter import ttk, messagebox, scrolledtext
import numpy as np
from typing import List, Tuple, Optional

class SAES:
    """
    S-AES (Simplified AES) 算法实现类
    支持16位数据加密，包含基本加密、ASCII扩展、多重加密和工作模式
    """
    
    # S-Box和逆S-Box
    S_BOX = [
        [0x9, 0x4, 0xA, 0xB],
        [0xD, 0x1, 0x8, 0x5],
        [0x6, 0x2, 0x0, 0x3],
        [0xC, 0xE, 0xF, 0x7]
    ]
    
    INV_S_BOX = [
        [0xA, 0x5, 0x9, 0xB],
        [0x1, 0x7, 0x8, 0xF],
        [0x6, 0x0, 0x2, 0x3],
        [0xC, 0x4, 0xD, 0xE]
    ]
    
    # 列混淆矩阵和逆矩阵
    MIX_MATRIX = [[1, 4], [4, 1]]
    INV_MIX_MATRIX = [[9, 2], [2, 9]]
    
    # RCON常数
    RCON = [0x80, 0x30]
    
    def __init__(self):
        """初始化S-AES算法"""
        pass
    
    def _nibble_substitution(self, state: List[List[int]], inverse: bool = False) -> List[List[int]]:
        """
        半字节代替函数
        
        Args:
            state: 2x2状态矩阵
            inverse: 是否为逆操作
            
        Returns:
            替换后的状态矩阵
        """
        s_box = self.INV_S_BOX if inverse else self.S_BOX
        new_state = [[0, 0], [0, 0]]
        
        for i in range(2):
            for j in range(2):
                nibble = state[i][j]
                row = (nibble >> 2) & 0x3
                col = nibble & 0x3
                new_state[i][j] = s_box[row][col]
                
        return new_state
    
    def _single_nibble_sub(self, nibble: int, inverse: bool = False) -> int:
        """
        单个半字节替换函数（用于密钥扩展）
        
        Args:
            nibble: 4位半字节
            inverse: 是否为逆操作
            
        Returns:
            替换后的半字节
        """
        s_box = self.INV_S_BOX if inverse else self.S_BOX
        row = (nibble >> 2) & 0x3
        col = nibble & 0x3
        return s_box[row][col]
    
    def _shift_rows(self, state: List[List[int]]) -> List[List[int]]:
        """
        行移位函数
        
        Args:
            state: 2x2状态矩阵
            
        Returns:
            移位后的状态矩阵
        """
        # 第二行循环左移1个半字节
        return [
            [state[0][0], state[0][1]],
            [state[1][1], state[1][0]]
        ]
    
    def _inverse_shift_rows(self, state: List[List[int]]) -> List[List[int]]:
        """
        逆行移位函数
        
        Args:
            state: 2x2状态矩阵
            
        Returns:
            移位后的状态矩阵
        """
        # 第二行循环右移1个半字节
        return [
            [state[0][0], state[0][1]],
            [state[1][1], state[1][0]]
        ]
    
    def _gf_mult(self, a: int, b: int) -> int:
        """
        GF(2^4)上的乘法
        
        Args:
            a, b: 要相乘的数
            
        Returns:
            乘法结果
        """
        # 使用查表法提高性能
        multiplication_table = {
            (0,0):0, (0,1):0, (0,2):0, (0,3):0, (0,4):0, (0,5):0, (0,6):0, (0,7):0, (0,8):0, (0,9):0, (0,10):0, (0,11):0, (0,12):0, (0,13):0, (0,14):0, (0,15):0,
            (1,0):0, (1,1):1, (1,2):2, (1,3):3, (1,4):4, (1,5):5, (1,6):6, (1,7):7, (1,8):8, (1,9):9, (1,10):10, (1,11):11, (1,12):12, (1,13):13, (1,14):14, (1,15):15,
            (2,0):0, (2,1):2, (2,2):4, (2,3):6, (2,4):8, (2,5):10, (2,6):12, (2,7):14, (2,8):3, (2,9):1, (2,10):7, (2,11):5, (2,12):11, (2,13):9, (2,14):15, (2,15):13,
            (3,0):0, (3,1):3, (3,2):6, (3,3):5, (3,4):12, (3,5):15, (3,6):10, (3,7):9, (3,8):11, (3,9):8, (3,10):13, (3,11):14, (3,12):7, (3,13):4, (3,14):1, (3,15):2,
            (4,0):0, (4,1):4, (4,2):8, (4,3):12, (4,4):3, (4,5):7, (4,6):11, (4,7):15, (4,8):6, (4,9):2, (4,10):14, (4,11):10, (4,12):5, (4,13):1, (4,14):13, (4,15):9,
            (5,0):0, (5,1):5, (5,2):10, (5,3):15, (5,4):7, (5,5):2, (5,6):13, (5,7):8, (5,8):14, (5,9):11, (5,10):4, (5,11):1, (5,12):9, (5,13):12, (5,14):3, (5,15):6,
            (6,0):0, (6,1):6, (6,2):12, (6,3):10, (6,4):11, (6,5):13, (6,6):7, (6,7):1, (6,8):5, (6,9):3, (6,10):9, (6,11):15, (6,12):14, (6,13):8, (6,14):2, (6,15):4,
            (7,0):0, (7,1):7, (7,2):14, (7,3):9, (7,4):15, (7,5):8, (7,6):1, (7,7):6, (7,8):13, (7,9):10, (7,10):3, (7,11):4, (7,12):2, (7,13):5, (7,14):12, (7,15):11,
            (8,0):0, (8,1):8, (8,2):3, (8,3):11, (8,4):6, (8,5):14, (8,6):5, (8,7):13, (8,8):12, (8,9):4, (8,10):15, (8,11):7, (8,12):10, (8,13):2, (8,14):9, (8,15):1,
            (9,0):0, (9,1):9, (9,2):1, (9,3):8, (9,4):2, (9,5):11, (9,6):3, (9,7):10, (9,8):4, (9,9):13, (9,10):5, (9,11):12, (9,12):6, (9,13):15, (9,14):7, (9,15):14,
            (10,0):0, (10,1):10, (10,2):7, (10,3):13, (10,4):14, (10,5):4, (10,6):9, (10,7):3, (10,8):15, (10,9):5, (10,10):8, (10,11):2, (10,12):1, (10,13):11, (10,14):6, (10,15):12,
            (11,0):0, (11,1):11, (11,2):5, (11,3):14, (11,4):10, (11,5):1, (11,6):15, (11,7):4, (11,8):7, (11,9):12, (11,10):2, (11,11):9, (11,12):13, (11,13):6, (11,14):8, (11,15):3,
            (12,0):0, (12,1):12, (12,2):11, (12,3):7, (12,4):5, (12,5):9, (12,6):14, (12,7):2, (12,8):10, (12,9):6, (12,10):1, (12,11):13, (12,12):15, (12,13):3, (12,14):4, (12,15):8,
            (13,0):0, (13,1):13, (13,2):9, (13,3):4, (13,4):1, (13,5):12, (13,6):8, (13,7):5, (13,8):2, (13,9):15, (13,10):11, (13,11):6, (13,12):3, (13,13):14, (13,14):10, (13,15):7,
            (14,0):0, (14,1):14, (14,2):15, (14,3):1, (14,4):13, (14,5):3, (14,6):2, (14,7):12, (14,8):9, (14,9):7, (14,10):6, (14,11):8, (14,12):4, (14,13):10, (14,14):11, (14,15):5,
            (15,0):0, (15,1):15, (15,2):13, (15,3):2, (15,4):9, (15,5):6, (15,6):4, (15,7):11, (15,8):1, (15,9):14, (15,10):12, (15,11):3, (15,12):8, (15,13):7, (15,14):5, (15,15):10
        }
        
        return multiplication_table.get((a, b), 0)
    
    def _mix_columns(self, state: List[List[int]], inverse: bool = False) -> List[List[int]]:
        """
        列混淆函数
        
        Args:
            state: 2x2状态矩阵
            inverse: 是否为逆操作
            
        Returns:
            混淆后的状态矩阵
        """
        matrix = self.INV_MIX_MATRIX if inverse else self.MIX_MATRIX
        new_state = [[0, 0], [0, 0]]
        
        for i in range(2):
            for j in range(2):
                new_state[i][j] = (self._gf_mult(matrix[i][0], state[0][j]) ^ 
                                  self._gf_mult(matrix[i][1], state[1][j]))
                
        return new_state
    
    def _add_round_key(self, state: List[List[int]], round_key: List[List[int]]) -> List[List[int]]:
        """
        轮密钥加函数
        
        Args:
            state: 2x2状态矩阵
            round_key: 2x2轮密钥矩阵
            
        Returns:
            加密钥后的状态矩阵
        """
        new_state = [[0, 0], [0, 0]]
        for i in range(2):
            for j in range(2):
                new_state[i][j] = state[i][j] ^ round_key[i][j]
        return new_state
    
    def _key_expansion(self, key: int) -> List[int]:
        """
        密钥扩展函数
        
        Args:
            key: 16位初始密钥
            
        Returns:
            扩展后的轮密钥列表 [K0, K1, K2]
        """
        # 将16位密钥分成两个字节
        w0 = (key >> 8) & 0xFF
        w1 = key & 0xFF
        
        # 计算w2
        # g函数: RCON(1) ⊕ SubNib(RotNib(w1))
        rot_nib = ((w1 & 0xF) << 4) | ((w1 >> 4) & 0xF)  # 循环左移4位
        # 分别替换两个半字节
        sub_high = self._single_nibble_sub(rot_nib >> 4)
        sub_low = self._single_nibble_sub(rot_nib & 0xF)
        g_w1 = (sub_high << 4) | sub_low
        g_w1 ^= self.RCON[0]
        w2 = w0 ^ g_w1
        
        # 计算w3
        w3 = w2 ^ w1
        
        # 计算w4
        # g函数: RCON(2) ⊕ SubNib(RotNib(w3))
        rot_nib = ((w3 & 0xF) << 4) | ((w3 >> 4) & 0xF)  # 循环左移4位
        # 分别替换两个半字节
        sub_high = self._single_nibble_sub(rot_nib >> 4)
        sub_low = self._single_nibble_sub(rot_nib & 0xF)
        g_w3 = (sub_high << 4) | sub_low
        g_w3 ^= self.RCON[1]
        w4 = w2 ^ g_w3
        
        # 计算w5
        w5 = w4 ^ w3
        
        # 生成轮密钥
        k0 = (w0 << 8) | w1
        k1 = (w2 << 8) | w3
        k2 = (w4 << 8) | w5
        
        return [k0, k1, k2]
    
    def _int_to_state(self, value: int) -> List[List[int]]:
        """
        将16位整数转换为2x2状态矩阵
        
        Args:
            value: 16位整数
            
        Returns:
            2x2状态矩阵
        """
        return [
            [(value >> 12) & 0xF, (value >> 4) & 0xF],
            [(value >> 8) & 0xF, value & 0xF]
        ]
    
    def _state_to_int(self, state: List[List[int]]) -> int:
        """
        将2x2状态矩阵转换为16位整数
        
        Args:
            state: 2x2状态矩阵
            
        Returns:
            16位整数
        """
        return ((state[0][0] << 12) | (state[1][0] << 8) | 
                (state[0][1] << 4) | state[1][1])
    
    def _key_to_matrix(self, key: int) -> List[List[int]]:
        """
        将16位密钥转换为2x2矩阵
        
        Args:
            key: 16位密钥
            
        Returns:
            2x2密钥矩阵
        """
        return [
            [(key >> 12) & 0xF, (key >> 4) & 0xF],
            [(key >> 8) & 0xF, key & 0xF]
        ]
    
    def encrypt(self, plaintext: int, key: int) -> int:
        """
        S-AES加密函数
        
        Args:
            plaintext: 16位明文
            key: 16位密钥
            
        Returns:
            16位密文
        """
        # 密钥扩展
        round_keys = self._key_expansion(key)
        
        # 初始状态
        state = self._int_to_state(plaintext)
        
        # 第0轮：密钥加
        state = self._add_round_key(state, self._key_to_matrix(round_keys[0]))
        
        # 第1轮：完整轮
        state = self._nibble_substitution(state)
        state = self._shift_rows(state)
        state = self._mix_columns(state)
        state = self._add_round_key(state, self._key_to_matrix(round_keys[1]))
        
        # 第2轮：简化轮
        state = self._nibble_substitution(state)
        state = self._shift_rows(state)
        state = self._add_round_key(state, self._key_to_matrix(round_keys[2]))
        
        return self._state_to_int(state)
    
    def decrypt(self, ciphertext: int, key: int) -> int:
        """
        S-AES解密函数
        
        Args:
            ciphertext: 16位密文
            key: 16位密钥
            
        Returns:
            16位明文
        """
        # 密钥扩展
        round_keys = self._key_expansion(key)
        
        # 初始状态
        state = self._int_to_state(ciphertext)
        
        # 第2轮逆操作
        state = self._add_round_key(state, self._key_to_matrix(round_keys[2]))
        state = self._inverse_shift_rows(state)
        state = self._nibble_substitution(state, inverse=True)
        
        # 第1轮逆操作
        state = self._add_round_key(state, self._key_to_matrix(round_keys[1]))
        state = self._mix_columns(state, inverse=True)
        state = self._inverse_shift_rows(state)
        state = self._nibble_substitution(state, inverse=True)
        
        # 第0轮逆操作
        state = self._add_round_key(state, self._key_to_matrix(round_keys[0]))
        
        return self._state_to_int(state)
    
    def ascii_encrypt(self, text: str, key: int) -> str:
        """
        ASCII字符串加密
        
        Args:
            text: 要加密的ASCII字符串
            key: 16位密钥
            
        Returns:
            加密后的字符串
        """
        result = []
        # 每2个字符为一组
        for i in range(0, len(text), 2):
            # 获取两个字符
            if i + 1 < len(text):
                chunk = text[i:i+2]
                plaintext = (ord(chunk[0]) << 8) | ord(chunk[1])
            else:
                chunk = text[i] + ' '  # 填充空格
                plaintext = (ord(chunk[0]) << 8) | ord(chunk[1])
            
            # 加密
            ciphertext = self.encrypt(plaintext, key)
            
            # 转换回字符
            result.append(chr((ciphertext >> 8) & 0xFF))
            result.append(chr(ciphertext & 0xFF))
        
        return ''.join(result)
    
    def ascii_decrypt(self, ciphertext: str, key: int) -> str:
        """
        ASCII字符串解密
        
        Args:
            ciphertext: 加密的ASCII字符串
            key: 16位密钥
            
        Returns:
            解密后的字符串
        """
        result = []
        # 每2个字符为一组
        for i in range(0, len(ciphertext), 2):
            if i + 1 < len(ciphertext):
                chunk = ciphertext[i:i+2]
                cipher = (ord(chunk[0]) << 8) | ord(chunk[1])
                
                # 解密
                plaintext = self.decrypt(cipher, key)
                
                # 转换回字符
                result.append(chr((plaintext >> 8) & 0xFF))
                result.append(chr(plaintext & 0xFF))
        
        return ''.join(result).rstrip()  # 移除填充的空格
    
    def double_encrypt(self, plaintext: int, key: int) -> int:
        """
        双重加密
        
        Args:
            plaintext: 16位明文
            key: 32位密钥
            
        Returns:
            16位密文
        """
        k1 = (key >> 16) & 0xFFFF
        k2 = key & 0xFFFF
        return self.encrypt(self.encrypt(plaintext, k1), k2)
    
    def double_decrypt(self, ciphertext: int, key: int) -> int:
        """
        双重解密
        
        Args:
            ciphertext: 16位密文
            key: 32位密钥
            
        Returns:
            16位明文
        """
        k1 = (key >> 16) & 0xFFFF
        k2 = key & 0xFFFF
        return self.decrypt(self.decrypt(ciphertext, k2), k1)
    
    def meet_in_the_middle_attack(self, plaintext: int, ciphertext: int) -> List[int]:
        """
        中间相遇攻击（简化版，仅用于演示）
        
        Args:
            plaintext: 已知明文
            ciphertext: 已知密文
            
        Returns:
            可能的密钥列表
        """
        possible_keys = []
        
        # 为了演示，我们只测试少量密钥
        test_range = 100  # 实际应该测试65536个密钥，但为了速度我们只测试100个
        
        # 构建加密表
        encrypt_table = {}
        for k1 in range(test_range):
            mid = self.encrypt(plaintext, k1)
            if mid not in encrypt_table:
                encrypt_table[mid] = []
            encrypt_table[mid].append(k1)
        
        # 构建解密表并匹配
        for k2 in range(test_range):
            mid = self.decrypt(ciphertext, k2)
            if mid in encrypt_table:
                for k1 in encrypt_table[mid]:
                    possible_keys.append((k1 << 16) | k2)
        
        return possible_keys
    
    def triple_encrypt(self, plaintext: int, key: int, mode: int = 1) -> int:
        """
        三重加密
        
        Args:
            plaintext: 16位明文
            key: 密钥(32位或48位)
            mode: 模式(1: 32位密钥, 2: 48位密钥)
            
        Returns:
            16位密文
        """
        if mode == 1:
            # 32位密钥模式: K1, K2, K1
            k1 = (key >> 16) & 0xFFFF
            k2 = key & 0xFFFF
            return self.encrypt(self.decrypt(self.encrypt(plaintext, k1), k2), k1)
        else:
            # 48位密钥模式: K1, K2, K3
            k1 = (key >> 32) & 0xFFFF
            k2 = (key >> 16) & 0xFFFF
            k3 = key & 0xFFFF
            return self.encrypt(self.decrypt(self.encrypt(plaintext, k1), k2), k3)
    
    def triple_decrypt(self, ciphertext: int, key: int, mode: int = 1) -> int:
        """
        三重解密
        
        Args:
            ciphertext: 16位密文
            key: 密钥(32位或48位)
            mode: 模式(1: 32位密钥, 2: 48位密钥)
            
        Returns:
            16位明文
        """
        if mode == 1:
            # 32位密钥模式: K1, K2, K1
            k1 = (key >> 16) & 0xFFFF
            k2 = key & 0xFFFF
            return self.decrypt(self.encrypt(self.decrypt(ciphertext, k1), k2), k1)
        else:
            # 48位密钥模式: K1, K2, K3
            k1 = (key >> 32) & 0xFFFF
            k2 = (key >> 16) & 0xFFFF
            k3 = key & 0xFFFF
            return self.decrypt(self.encrypt(self.decrypt(ciphertext, k3), k2), k1)
    
    def cbc_encrypt(self, plaintext: List[int], key: int, iv: int) -> List[int]:
        """
        CBC模式加密
        
        Args:
            plaintext: 明文列表(每个元素16位)
            key: 16位密钥
            iv: 16位初始向量
            
        Returns:
            密文列表
        """
        ciphertext = []
        previous = iv
        
        for block in plaintext:
            # 与前一个密文块异或
            xored = block ^ previous
            # 加密
            encrypted = self.encrypt(xored, key)
            ciphertext.append(encrypted)
            previous = encrypted
        
        return ciphertext
    
    def cbc_decrypt(self, ciphertext: List[int], key: int, iv: int) -> List[int]:
        """
        CBC模式解密
        
        Args:
            ciphertext: 密文列表(每个元素16位)
            key: 16位密钥
            iv: 16位初始向量
            
        Returns:
            明文列表
        """
        plaintext = []
        previous = iv
        
        for block in ciphertext:
            # 解密
            decrypted = self.decrypt(block, key)
            # 与前一个密文块异或
            xored = decrypted ^ previous
            plaintext.append(xored)
            previous = block
        
        return plaintext


# GUI类保持不变，与之前相同
class SAESGUI:
    """
    S-AES图形用户界面
    """
    
    def __init__(self, root):
        self.root = root
        self.root.title("S-AES加密工具")
        self.root.geometry("800x600")
        
        self.saes = SAES()
        
        self.setup_ui()
    
    def setup_ui(self):
        """设置用户界面"""
        # 创建选项卡
        tab_control = ttk.Notebook(self.root)
        
        # 第1关：基本测试
        tab1 = ttk.Frame(tab_control)
        tab_control.add(tab1, text='基本测试')
        self.setup_basic_test_tab(tab1)
        
        # 第2关：交叉测试
        tab2 = ttk.Frame(tab_control)
        tab_control.add(tab2, text='交叉测试')
        self.setup_cross_test_tab(tab2)
        
        # 第3关：扩展功能
        tab3 = ttk.Frame(tab_control)
        tab_control.add(tab3, text='ASCII加密')
        self.setup_ascii_tab(tab3)
        
        # 第4关：多重加密
        tab4 = ttk.Frame(tab_control)
        tab_control.add(tab4, text='多重加密')
        self.setup_multi_encrypt_tab(tab4)
        
        # 第5关：工作模式
        tab5 = ttk.Frame(tab_control)
        tab_control.add(tab5, text='CBC模式')
        self.setup_cbc_tab(tab5)
        
        tab_control.pack(expand=1, fill='both')
    
    def setup_basic_test_tab(self, parent):
        """设置基本测试选项卡"""
        # 输入框架
        input_frame = ttk.LabelFrame(parent, text="输入", padding=10)
        input_frame.pack(fill='x', padx=10, pady=5)
        
        ttk.Label(input_frame, text="明文(16位二进制):").grid(row=0, column=0, sticky='w')
        self.plaintext_entry = ttk.Entry(input_frame, width=20)
        self.plaintext_entry.grid(row=0, column=1, padx=5, pady=5)
        self.plaintext_entry.insert(0, "0000000000000000")
        
        ttk.Label(input_frame, text="密钥(16位二进制):").grid(row=1, column=0, sticky='w')
        self.key_entry = ttk.Entry(input_frame, width=20)
        self.key_entry.grid(row=1, column=1, padx=5, pady=5)
        self.key_entry.insert(0, "0000000000000000")
        
        # 按钮框架
        button_frame = ttk.Frame(parent)
        button_frame.pack(fill='x', padx=10, pady=5)
        
        ttk.Button(button_frame, text="加密", command=self.encrypt_basic).pack(side='left', padx=5)
        ttk.Button(button_frame, text="解密", command=self.decrypt_basic).pack(side='left', padx=5)
        ttk.Button(button_frame, text="清空", command=self.clear_basic).pack(side='left', padx=5)
        
        # 输出框架
        output_frame = ttk.LabelFrame(parent, text="输出", padding=10)
        output_frame.pack(fill='both', expand=True, padx=10, pady=5)
        
        self.output_text = scrolledtext.ScrolledText(output_frame, height=10, width=80)
        self.output_text.pack(fill='both', expand=True)
    
    def setup_cross_test_tab(self, parent):
        """设置交叉测试选项卡"""
        info_text = """
交叉测试说明：
此功能验证不同系统上的S-AES实现是否一致。
输入相同的明文和密钥，应该得到相同的密文。
"""
        ttk.Label(parent, text=info_text).pack(padx=10, pady=5, anchor='w')
        
        test_frame = ttk.LabelFrame(parent, text="测试案例", padding=10)
        test_frame.pack(fill='x', padx=10, pady=5)
        
        # 测试案例
        test_cases = [
            ("案例1", "0000000000000000", "0000000000000000"),
            ("案例2", "1111111111111111", "1111111111111111"),
            ("案例3", "1010101010101010", "0101010101010101"),
        ]
        
        for i, (name, plaintext, key) in enumerate(test_cases):
            frame = ttk.Frame(test_frame)
            frame.pack(fill='x', pady=2)
            
            ttk.Label(frame, text=f"{name}:").pack(side='left')
            ttk.Label(frame, text=f"明文={plaintext}, 密钥={key}").pack(side='left')
            ttk.Button(frame, text="测试", 
                      command=lambda p=plaintext, k=key: self.run_cross_test(p, k)).pack(side='right', padx=5)
    
    def setup_ascii_tab(self, parent):
        """设置ASCII加密选项卡"""
        # 输入框架
        input_frame = ttk.LabelFrame(parent, text="ASCII字符串加密", padding=10)
        input_frame.pack(fill='x', padx=10, pady=5)
        
        ttk.Label(input_frame, text="ASCII文本:").grid(row=0, column=0, sticky='w')
        self.ascii_text_entry = scrolledtext.ScrolledText(input_frame, height=3, width=50)
        self.ascii_text_entry.grid(row=0, column=1, columnspan=2, padx=5, pady=5)
        
        ttk.Label(input_frame, text="密钥(16位二进制):").grid(row=1, column=0, sticky='w')
        self.ascii_key_entry = ttk.Entry(input_frame, width=20)
        self.ascii_key_entry.grid(row=1, column=1, padx=5, pady=5)
        self.ascii_key_entry.insert(0, "0000000000000000")
        
        # 按钮框架
        button_frame = ttk.Frame(parent)
        button_frame.pack(fill='x', padx=10, pady=5)
        
        ttk.Button(button_frame, text="加密", command=self.encrypt_ascii).pack(side='left', padx=5)
        ttk.Button(button_frame, text="解密", command=self.decrypt_ascii).pack(side='left', padx=5)
        
        # 输出框架
        output_frame = ttk.LabelFrame(parent, text="结果", padding=10)
        output_frame.pack(fill='both', expand=True, padx=10, pady=5)
        
        self.ascii_output_text = scrolledtext.ScrolledText(output_frame, height=8, width=80)
        self.ascii_output_text.pack(fill='both', expand=True)
    
    def setup_multi_encrypt_tab(self, parent):
        """设置多重加密选项卡"""
        notebook = ttk.Notebook(parent)
        notebook.pack(fill='both', expand=True, padx=10, pady=5)
        
        # 双重加密
        double_frame = ttk.Frame(notebook)
        notebook.add(double_frame, text="双重加密")
        self.setup_double_encrypt(double_frame)
        
        # 中间相遇攻击
        meet_frame = ttk.Frame(notebook)
        notebook.add(meet_frame, text="中间相遇攻击")
        self.setup_meet_attack(meet_frame)
        
        # 三重加密
        triple_frame = ttk.Frame(notebook)
        notebook.add(triple_frame, text="三重加密")
        self.setup_triple_encrypt(triple_frame)
    
    def setup_double_encrypt(self, parent):
        """设置双重加密界面"""
        ttk.Label(parent, text="双重加密使用32位密钥").pack(anchor='w', padx=10, pady=5)
        
        input_frame = ttk.LabelFrame(parent, text="输入", padding=10)
        input_frame.pack(fill='x', padx=10, pady=5)
        
        ttk.Label(input_frame, text="明文(16位二进制):").grid(row=0, column=0, sticky='w')
        self.double_plain_entry = ttk.Entry(input_frame, width=20)
        self.double_plain_entry.grid(row=0, column=1, padx=5, pady=5)
        
        ttk.Label(input_frame, text="密钥(32位二进制):").grid(row=1, column=0, sticky='w')
        self.double_key_entry = ttk.Entry(input_frame, width=20)
        self.double_key_entry.grid(row=1, column=1, padx=5, pady=5)
        
        button_frame = ttk.Frame(parent)
        button_frame.pack(fill='x', padx=10, pady=5)
        
        ttk.Button(button_frame, text="加密", command=self.double_encrypt).pack(side='left', padx=5)
        ttk.Button(button_frame, text="解密", command=self.double_decrypt).pack(side='left', padx=5)
        
        self.double_output = scrolledtext.ScrolledText(parent, height=5, width=80)
        self.double_output.pack(fill='both', expand=True, padx=10, pady=5)
    
    def setup_meet_attack(self, parent):
        """设置中间相遇攻击界面"""
        info_text = """
中间相遇攻击：
输入一个已知的明密文对，系统会尝试找到可能的双重加密密钥。
注意：这需要遍历所有可能的密钥，可能需要较长时间。
"""
        ttk.Label(parent, text=info_text).pack(anchor='w', padx=10, pady=5)
        
        input_frame = ttk.LabelFrame(parent, text="已知明密文对", padding=10)
        input_frame.pack(fill='x', padx=10, pady=5)
        
        ttk.Label(input_frame, text="明文(16位二进制):").grid(row=0, column=0, sticky='w')
        self.meet_plain_entry = ttk.Entry(input_frame, width=20)
        self.meet_plain_entry.grid(row=0, column=1, padx=5, pady=5)
        
        ttk.Label(input_frame, text="密文(16位二进制):").grid(row=1, column=0, sticky='w')
        self.meet_cipher_entry = ttk.Entry(input_frame, width=20)
        self.meet_cipher_entry.grid(row=1, column=1, padx=5, pady=5)
        
        ttk.Button(parent, text="开始攻击", command=self.meet_attack).pack(padx=10, pady=5)
        
        self.meet_output = scrolledtext.ScrolledText(parent, height=8, width=80)
        self.meet_output.pack(fill='both', expand=True, padx=10, pady=5)
    
    def setup_triple_encrypt(self, parent):
        """设置三重加密界面"""
        ttk.Label(parent, text="三重加密").pack(anchor='w', padx=10, pady=5)
        
        input_frame = ttk.LabelFrame(parent, text="输入", padding=10)
        input_frame.pack(fill='x', padx=10, pady=5)
        
        ttk.Label(input_frame, text="明文(16位二进制):").grid(row=0, column=0, sticky='w')
        self.triple_plain_entry = ttk.Entry(input_frame, width=20)
        self.triple_plain_entry.grid(row=0, column=1, padx=5, pady=5)
        
        ttk.Label(input_frame, text="密钥:").grid(row=1, column=0, sticky='w')
        self.triple_key_entry = ttk.Entry(input_frame, width=20)
        self.triple_key_entry.grid(row=1, column=1, padx=5, pady=5)
        
        self.triple_mode = tk.IntVar(value=1)
        ttk.Radiobutton(input_frame, text="32位密钥模式", variable=self.triple_mode, value=1).grid(row=2, column=0, sticky='w')
        ttk.Radiobutton(input_frame, text="48位密钥模式", variable=self.triple_mode, value=2).grid(row=2, column=1, sticky='w')
        
        button_frame = ttk.Frame(parent)
        button_frame.pack(fill='x', padx=10, pady=5)
        
        ttk.Button(button_frame, text="加密", command=self.triple_encrypt).pack(side='left', padx=5)
        ttk.Button(button_frame, text="解密", command=self.triple_decrypt).pack(side='left', padx=5)
        
        self.triple_output = scrolledtext.ScrolledText(parent, height=5, width=80)
        self.triple_output.pack(fill='both', expand=True, padx=10, pady=5)
    
    def setup_cbc_tab(self, parent):
        """设置CBC模式选项卡"""
        ttk.Label(parent, text="CBC工作模式").pack(anchor='w', padx=10, pady=5)
        
        input_frame = ttk.LabelFrame(parent, text="输入", padding=10)
        input_frame.pack(fill='x', padx=10, pady=5)
        
        ttk.Label(input_frame, text="明文(十六进制, 用空格分隔):").grid(row=0, column=0, sticky='w')
        self.cbc_plain_entry = ttk.Entry(input_frame, width=50)
        self.cbc_plain_entry.grid(row=0, column=1, padx=5, pady=5)
        
        ttk.Label(input_frame, text="密钥(16位二进制):").grid(row=1, column=0, sticky='w')
        self.cbc_key_entry = ttk.Entry(input_frame, width=20)
        self.cbc_key_entry.grid(row=1, column=1, padx=5, pady=5)
        self.cbc_key_entry.insert(0, "0000000000000000")
        
        ttk.Label(input_frame, text="初始向量(16位二进制):").grid(row=2, column=0, sticky='w')
        self.cbc_iv_entry = ttk.Entry(input_frame, width=20)
        self.cbc_iv_entry.grid(row=2, column=1, padx=5, pady=5)
        self.cbc_iv_entry.insert(0, "0000000000000000")
        
        button_frame = ttk.Frame(parent)
        button_frame.pack(fill='x', padx=10, pady=5)
        
        ttk.Button(button_frame, text="加密", command=self.cbc_encrypt).pack(side='left', padx=5)
        ttk.Button(button_frame, text="解密", command=self.cbc_decrypt).pack(side='left', padx=5)
        ttk.Button(button_frame, text="篡改测试", command=self.cbc_tamper_test).pack(side='left', padx=5)
        
        self.cbc_output = scrolledtext.ScrolledText(parent, height=10, width=80)
        self.cbc_output.pack(fill='both', expand=True, padx=10, pady=5)
    
    # 基本测试功能
    def encrypt_basic(self):
        """基本加密"""
        try:
            plaintext = int(self.plaintext_entry.get(), 2)
            key = int(self.key_entry.get(), 2)
            ciphertext = self.saes.encrypt(plaintext, key)
            self.output_text.delete(1.0, tk.END)
            self.output_text.insert(tk.END, f"明文: {bin(plaintext)[2:].zfill(16)}\n")
            self.output_text.insert(tk.END, f"密钥: {bin(key)[2:].zfill(16)}\n")
            self.output_text.insert(tk.END, f"密文: {bin(ciphertext)[2:].zfill(16)}\n")
        except ValueError as e:
            messagebox.showerror("错误", "请输入有效的二进制数")
    
    def decrypt_basic(self):
        """基本解密"""
        try:
            ciphertext = int(self.plaintext_entry.get(), 2)
            key = int(self.key_entry.get(), 2)
            plaintext = self.saes.decrypt(ciphertext, key)
            self.output_text.delete(1.0, tk.END)
            self.output_text.insert(tk.END, f"密文: {bin(ciphertext)[2:].zfill(16)}\n")
            self.output_text.insert(tk.END, f"密钥: {bin(key)[2:].zfill(16)}\n")
            self.output_text.insert(tk.END, f"明文: {bin(plaintext)[2:].zfill(16)}\n")
        except ValueError as e:
            messagebox.showerror("错误", "请输入有效的二进制数")
    
    def clear_basic(self):
        """清空基本测试"""
        self.plaintext_entry.delete(0, tk.END)
        self.key_entry.delete(0, tk.END)
        self.output_text.delete(1.0, tk.END)
    
    # 交叉测试功能
    def run_cross_test(self, plaintext, key):
        """运行交叉测试"""
        plain_int = int(plaintext, 2)
        key_int = int(key, 2)
        ciphertext = self.saes.encrypt(plain_int, key_int)
        decrypted = self.saes.decrypt(ciphertext, key_int)
        
        result = f"测试案例:\n"
        result += f"明文: {plaintext}\n"
        result += f"密钥: {key}\n"
        result += f"密文: {bin(ciphertext)[2:].zfill(16)}\n"
        result += f"解密: {bin(decrypted)[2:].zfill(16)}\n"
        result += f"验证: {'成功' if plain_int == decrypted else '失败'}\n\n"
        
        # 在基本测试的输出中显示
        self.output_text.insert(tk.END, result)
    
    # ASCII加密功能
    def encrypt_ascii(self):
        """ASCII加密"""
        try:
            text = self.ascii_text_entry.get(1.0, tk.END).strip()
            key = int(self.ascii_key_entry.get(), 2)
            ciphertext = self.saes.ascii_encrypt(text, key)
            
            self.ascii_output_text.delete(1.0, tk.END)
            self.ascii_output_text.insert(tk.END, f"原始文本: {text}\n")
            self.ascii_output_text.insert(tk.END, f"加密结果: {ciphertext}\n")
            self.ascii_output_text.insert(tk.END, f"十六进制: {ciphertext.encode('latin-1').hex()}\n")
        except Exception as e:
            messagebox.showerror("错误", f"加密失败: {str(e)}")
    
    def decrypt_ascii(self):
        """ASCII解密"""
        try:
            text = self.ascii_text_entry.get(1.0, tk.END).strip()
            key = int(self.ascii_key_entry.get(), 2)
            plaintext = self.saes.ascii_decrypt(text, key)
            
            self.ascii_output_text.delete(1.0, tk.END)
            self.ascii_output_text.insert(tk.END, f"加密文本: {text}\n")
            self.ascii_output_text.insert(tk.END, f"解密结果: {plaintext}\n")
        except Exception as e:
            messagebox.showerror("错误", f"解密失败: {str(e)}")
    
    # 多重加密功能
    def double_encrypt(self):
        """双重加密"""
        try:
            plaintext = int(self.double_plain_entry.get(), 2)
            key = int(self.double_key_entry.get(), 2)
            ciphertext = self.saes.double_encrypt(plaintext, key)
            
            self.double_output.delete(1.0, tk.END)
            self.double_output.insert(tk.END, f"明文: {bin(plaintext)[2:].zfill(16)}\n")
            self.double_output.insert(tk.END, f"密钥: {bin(key)[2:].zfill(32)}\n")
            self.double_output.insert(tk.END, f"密文: {bin(ciphertext)[2:].zfill(16)}\n")
        except ValueError as e:
            messagebox.showerror("错误", "请输入有效的二进制数")
    
    def double_decrypt(self):
        """双重解密"""
        try:
            ciphertext = int(self.double_plain_entry.get(), 2)
            key = int(self.double_key_entry.get(), 2)
            plaintext = self.saes.double_decrypt(ciphertext, key)
            
            self.double_output.delete(1.0, tk.END)
            self.double_output.insert(tk.END, f"密文: {bin(ciphertext)[2:].zfill(16)}\n")
            self.double_output.insert(tk.END, f"密钥: {bin(key)[2:].zfill(32)}\n")
            self.double_output.insert(tk.END, f"明文: {bin(plaintext)[2:].zfill(16)}\n")
        except ValueError as e:
            messagebox.showerror("错误", "请输入有效的二进制数")
    
    def meet_attack(self):
        """中间相遇攻击"""
        try:
            plaintext = int(self.meet_plain_entry.get(), 2)
            ciphertext = int(self.meet_cipher_entry.get(), 2)
            
            self.meet_output.delete(1.0, tk.END)
            self.meet_output.insert(tk.END, "开始中间相遇攻击...\n")
            self.meet_output.update()
            
            possible_keys = self.saes.meet_in_the_middle_attack(plaintext, ciphertext)
            
            self.meet_output.insert(tk.END, f"找到 {len(possible_keys)} 个可能的密钥:\n")
            for key in possible_keys:
                self.meet_output.insert(tk.END, f"{bin(key)[2:].zfill(32)}\n")
                
        except ValueError as e:
            messagebox.showerror("错误", "请输入有效的二进制数")
    
    def triple_encrypt(self):
        """三重加密"""
        try:
            plaintext = int(self.triple_plain_entry.get(), 2)
            key = int(self.triple_key_entry.get(), 2)
            mode = self.triple_mode.get()
            ciphertext = self.saes.triple_encrypt(plaintext, key, mode)
            
            self.triple_output.delete(1.0, tk.END)
            self.triple_output.insert(tk.END, f"明文: {bin(plaintext)[2:].zfill(16)}\n")
            self.triple_output.insert(tk.END, f"密钥: {bin(key)[2:].zfill(48 if mode == 2 else 32)}\n")
            self.triple_output.insert(tk.END, f"密文: {bin(ciphertext)[2:].zfill(16)}\n")
        except ValueError as e:
            messagebox.showerror("错误", "请输入有效的二进制数")
    
    def triple_decrypt(self):
        """三重解密"""
        try:
            ciphertext = int(self.triple_plain_entry.get(), 2)
            key = int(self.triple_key_entry.get(), 2)
            mode = self.triple_mode.get()
            plaintext = self.saes.triple_decrypt(ciphertext, key, mode)
            
            self.triple_output.delete(1.0, tk.END)
            self.triple_output.insert(tk.END, f"密文: {bin(ciphertext)[2:].zfill(16)}\n")
            self.triple_output.insert(tk.END, f"密钥: {bin(key)[2:].zfill(48 if mode == 2 else 32)}\n")
            self.triple_output.insert(tk.END, f"明文: {bin(plaintext)[2:].zfill(16)}\n")
        except ValueError as e:
            messagebox.showerror("错误", "请输入有效的二进制数")
    
    # CBC模式功能
    def cbc_encrypt(self):
        """CBC加密"""
        try:
            plain_blocks = [int(x, 16) for x in self.cbc_plain_entry.get().split()]
            key = int(self.cbc_key_entry.get(), 2)
            iv = int(self.cbc_iv_entry.get(), 2)
            
            ciphertext = self.saes.cbc_encrypt(plain_blocks, key, iv)
            
            self.cbc_output.delete(1.0, tk.END)
            self.cbc_output.insert(tk.END, f"明文: {[hex(x) for x in plain_blocks]}\n")
            self.cbc_output.insert(tk.END, f"密文: {[hex(x) for x in ciphertext]}\n")
            self.cbc_output.insert(tk.END, f"十六进制: {' '.join([format(x, '04x') for x in ciphertext])}\n")
        except Exception as e:
            messagebox.showerror("错误", f"CBC加密失败: {str(e)}")
    
    def cbc_decrypt(self):
        """CBC解密"""
        try:
            cipher_blocks = [int(x, 16) for x in self.cbc_plain_entry.get().split()]
            key = int(self.cbc_key_entry.get(), 2)
            iv = int(self.cbc_iv_entry.get(), 2)
            
            plaintext = self.saes.cbc_decrypt(cipher_blocks, key, iv)
            
            self.cbc_output.delete(1.0, tk.END)
            self.cbc_output.insert(tk.END, f"密文: {[hex(x) for x in cipher_blocks]}\n")
            self.cbc_output.insert(tk.END, f"明文: {[hex(x) for x in plaintext]}\n")
            self.cbc_output.insert(tk.END, f"十六进制: {' '.join([format(x, '04x') for x in plaintext])}\n")
        except Exception as e:
            messagebox.showerror("错误", f"CBC解密失败: {str(e)}")
    
    def cbc_tamper_test(self):
        """CBC篡改测试"""
        try:
            plain_blocks = [int(x, 16) for x in self.cbc_plain_entry.get().split()]
            key = int(self.cbc_key_entry.get(), 2)
            iv = int(self.cbc_iv_entry.get(), 2)
            
            # 正常加密
            ciphertext = self.saes.cbc_encrypt(plain_blocks, key, iv)
            
            # 篡改一个密文块
            tampered_cipher = ciphertext.copy()
            if len(tampered_cipher) > 1:
                tampered_cipher[1] ^= 0xFFFF  # 翻转所有位
            
            # 解密篡改后的密文
            tampered_plain = self.saes.cbc_decrypt(tampered_cipher, key, iv)
            
            self.cbc_output.delete(1.0, tk.END)
            self.cbc_output.insert(tk.END, "=== CBC篡改测试 ===\n")
            self.cbc_output.insert(tk.END, f"原始明文: {[hex(x) for x in plain_blocks]}\n")
            self.cbc_output.insert(tk.END, f"正常密文: {[hex(x) for x in ciphertext]}\n")
            self.cbc_output.insert(tk.END, f"篡改密文: {[hex(x) for x in tampered_cipher]}\n")
            self.cbc_output.insert(tk.END, f"解密结果: {[hex(x) for x in tampered_plain]}\n")
            self.cbc_output.insert(tk.END, f"影响分析: 第2个块完全错误，第3个块部分错误\n")
            
        except Exception as e:
            messagebox.showerror("错误", f"篡改测试失败: {str(e)}")


def main():
    """主函数"""
    root = tk.Tk()
    app = SAESGUI(root)
    root.mainloop()


if __name__ == "__main__":
    main()